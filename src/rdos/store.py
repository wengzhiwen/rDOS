"""SQLite (WAL) 状态存储：授权凭据、在途上传追踪、文件过期计划与审计日志。"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import threading
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Literal

GrantKind = Literal["upload", "share", "drop", "space"]

KIND_UPLOAD: GrantKind = "upload"
KIND_SHARE: GrantKind = "share"
KIND_DROP: GrantKind = "drop"
KIND_SPACE: GrantKind = "space"

_TOKEN_PREFIXES: dict[GrantKind, str] = {
    KIND_UPLOAD: "ukey",
    KIND_SHARE: "share",
    KIND_DROP: "drop",
    KIND_SPACE: "skey",
}

_SHARE_KEY_NORM_RE = re.compile(r"^[a-z0-9]{4,24}$")


def normalize_share_key(raw: str) -> str:
    """规范化短 share key：忽略空格与短横线、统一转小写（例如 '482 915' / 'Team-01' -> '482915' / 'team01'）。"""
    cleaned = (raw or "").strip().lower().replace(" ", "").replace("-", "")
    if not _SHARE_KEY_NORM_RE.match(cleaned):
        return ""
    return cleaned


def mask_share_key(normalized_key: str) -> str:
    """生成用于管理列表识别的脱敏短码提示（如 '58***1'）。"""
    if len(normalized_key) <= 4:
        return normalized_key[0] + "***"
    return f"{normalized_key[:2]}***{normalized_key[-1]}"


def token_prefix(kind: GrantKind) -> str:
    return _TOKEN_PREFIXES[kind]


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _fmt_dt(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _parse_dt(raw: str | None) -> datetime | None:
    if not raw:
        return None
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    return datetime.fromisoformat(raw).astimezone(timezone.utc)


def hash_secret(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def hash_passcode(passcode: str) -> str:
    """使用随机盐 + PBKDF2-HMAC-SHA256 哈希低熵提取码。"""
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", passcode.encode("utf-8"), salt, 120_000)
    return f"pbkdf2$120000${salt.hex()}${dk.hex()}"


def verify_passcode(passcode: str, stored: str) -> bool:
    if not stored:
        return True
    parts = stored.split("$")
    if len(parts) != 4 or parts[0] != "pbkdf2":
        return False
    try:
        iters = int(parts[1])
        salt = bytes.fromhex(parts[2])
        expected = bytes.fromhex(parts[3])
    except ValueError:
        return False
    got = hashlib.pbkdf2_hmac("sha256", passcode.encode("utf-8"), salt, iters)
    return hmac.compare_digest(got, expected)


@dataclass(frozen=True)
class Grant:
    id: str
    kind: GrantKind
    secret_hash: str
    passcode_hash: str
    directory: str
    target_file: str
    note: str
    max_size_mb: int
    max_total_mb: int
    max_files: int
    max_downloads: int
    blind: bool
    download_count: int
    upload_count: int
    uploaded_bytes: int
    created_at: datetime
    expires_at: datetime
    key_hint: str = ""
    last_used_at: datetime | None = None
    revoked_at: datetime | None = None

    @property
    def has_passcode(self) -> bool:
        return bool(self.passcode_hash)

    @property
    def is_single_file(self) -> bool:
        return bool(self.target_file)


@dataclass(frozen=True)
class TrackedUpload:
    upload_id: str
    object_key: str
    rel_path: str
    grant_id: str
    expected_parts: int
    part_size: int
    sha256: str
    content_type: str
    created_at: datetime
    expires_at: datetime


@dataclass(frozen=True)
class ExpiringObject:
    object_path: str
    expires_at: datetime
    created_at: datetime


@dataclass(frozen=True)
class AuditRecord:
    id: int
    ts: datetime
    actor_role: str
    key_id: str
    client_ip: str
    action: str
    target_path: str
    detail: str
    ok: bool


_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS grants (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    secret_hash TEXT NOT NULL,
    key_hint TEXT NOT NULL DEFAULT '',
    passcode_hash TEXT NOT NULL DEFAULT '',
    directory TEXT NOT NULL,
    target_file TEXT NOT NULL DEFAULT '',
    note TEXT NOT NULL DEFAULT '',
    max_size_mb INTEGER NOT NULL DEFAULT 0,
    max_total_mb INTEGER NOT NULL DEFAULT 0,
    max_files INTEGER NOT NULL DEFAULT 0,
    max_downloads INTEGER NOT NULL DEFAULT 0,
    blind INTEGER NOT NULL DEFAULT 0,
    download_count INTEGER NOT NULL DEFAULT 0,
    upload_count INTEGER NOT NULL DEFAULT 0,
    uploaded_bytes INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    last_used_at TEXT,
    revoked_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_grants_kind_expires ON grants(kind, expires_at);
CREATE INDEX IF NOT EXISTS idx_grants_kind_hash ON grants(kind, secret_hash);

CREATE TABLE IF NOT EXISTS tracked_uploads (
    upload_id TEXT PRIMARY KEY,
    object_key TEXT NOT NULL,
    rel_path TEXT NOT NULL,
    grant_id TEXT NOT NULL,
    expected_parts INTEGER NOT NULL DEFAULT 0,
    part_size INTEGER NOT NULL DEFAULT 0,
    sha256 TEXT NOT NULL DEFAULT '',
    content_type TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_tracked_uploads_expires ON tracked_uploads(expires_at);

CREATE TABLE IF NOT EXISTS expiring_objects (
    object_path TEXT PRIMARY KEY,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_expiring_objects_expires ON expiring_objects(expires_at);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    actor_role TEXT NOT NULL,
    key_id TEXT NOT NULL,
    client_ip TEXT NOT NULL DEFAULT '',
    action TEXT NOT NULL,
    target_path TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT '',
    ok INTEGER NOT NULL DEFAULT 1
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_ts ON audit_logs(ts DESC);

CREATE TABLE IF NOT EXISTS admin_sessions (
    nonce TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);
"""


def _row_to_grant(row: sqlite3.Row) -> Grant:
    created_at = _parse_dt(row["created_at"])
    expires_at = _parse_dt(row["expires_at"])
    assert created_at is not None and expires_at is not None
    keys = row.keys()
    return Grant(
        id=row["id"],
        kind=row["kind"],
        secret_hash=row["secret_hash"],
        key_hint=row["key_hint"] if "key_hint" in keys else "",
        passcode_hash=row["passcode_hash"],
        directory=row["directory"],
        target_file=row["target_file"],
        note=row["note"],
        max_size_mb=row["max_size_mb"],
        max_total_mb=row["max_total_mb"],
        max_files=row["max_files"],
        max_downloads=row["max_downloads"],
        blind=bool(row["blind"]),
        download_count=row["download_count"],
        upload_count=row["upload_count"],
        uploaded_bytes=row["uploaded_bytes"],
        created_at=created_at,
        expires_at=expires_at,
        last_used_at=_parse_dt(row["last_used_at"]),
        revoked_at=_parse_dt(row["revoked_at"]),
    )


def _row_to_upload(row: sqlite3.Row) -> TrackedUpload:
    created_at = _parse_dt(row["created_at"])
    expires_at = _parse_dt(row["expires_at"])
    assert created_at is not None and expires_at is not None
    return TrackedUpload(
        upload_id=row["upload_id"],
        object_key=row["object_key"],
        rel_path=row["rel_path"],
        grant_id=row["grant_id"],
        expected_parts=row["expected_parts"],
        part_size=row["part_size"],
        sha256=row["sha256"],
        content_type=row["content_type"],
        created_at=created_at,
        expires_at=expires_at,
    )


class Store:
    """单机极简 SQLite WAL 存储，所有写操作同步落盘、事务原子提交、线程安全。"""

    def __init__(self, db_path: str, *, now_fn: Callable[[], datetime] = utc_now) -> None:
        self._path = db_path
        self._now = now_fn
        self._lock = threading.RLock()

        if db_path != ":memory:":
            parent = Path(db_path).parent
            if str(parent) and str(parent) != ".":
                parent.mkdir(parents=True, exist_ok=True)
                try:
                    os.chmod(parent, 0o700)
                except OSError:
                    pass

        self._conn = sqlite3.connect(db_path, check_same_thread=False, timeout=10.0)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=FULL")
            self._conn.execute("PRAGMA foreign_keys=ON")
            self._conn.execute("PRAGMA busy_timeout=5000")
            # 兼容已有 v2 数据库平滑升级 key_hint 列
            cols = {
                r["name"]
                for r in self._conn.execute("PRAGMA table_info(grants)").fetchall()
            }
            if cols and "key_hint" not in cols:
                self._conn.execute(
                    "ALTER TABLE grants ADD COLUMN key_hint TEXT NOT NULL DEFAULT ''"
                )
            self._conn.executescript(_SCHEMA_SQL)
            self._conn.execute(
                "INSERT OR REPLACE INTO meta(key, value) VALUES('schema_version', '3')"
            )
            self._conn.commit()

        if db_path != ":memory:":
            try:
                os.chmod(db_path, 0o600)
            except OSError:
                pass

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def ping(self) -> None:
        with self._lock:
            self._conn.execute("SELECT 1").fetchone()

    # ---------- Grants ----------

    def create_grant(
        self,
        *,
        kind: GrantKind,
        directory: str,
        ttl: timedelta,
        note: str = "",
        target_file: str = "",
        passcode: str = "",
        max_size_mb: int = 0,
        max_total_mb: int = 0,
        max_files: int = 0,
        max_downloads: int = 0,
        blind: bool = False,
    ) -> tuple[str, Grant]:
        secret_raw = base64.urlsafe_b64encode(secrets.token_bytes(24)).decode("ascii").rstrip("=")
        secret_h = hash_secret(secret_raw)
        pass_h = hash_passcode(passcode) if passcode else ""
        now = self._now()
        expires_at = now + ttl

        with self._lock:
            for _ in range(5):
                gid = secrets.token_hex(4)
                try:
                    with self._conn:
                        self._conn.execute(
                            """
                            INSERT INTO grants (
                                id, kind, secret_hash, passcode_hash, directory, target_file,
                                note, max_size_mb, max_total_mb, max_files, max_downloads, blind,
                                created_at, expires_at
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                gid,
                                kind,
                                secret_h,
                                pass_h,
                                directory,
                                target_file,
                                note,
                                max_size_mb,
                                max_total_mb,
                                max_files,
                                max_downloads,
                                int(blind),
                                _fmt_dt(now),
                                _fmt_dt(expires_at),
                            ),
                        )
                    row = self._conn.execute("SELECT * FROM grants WHERE id = ?", (gid,)).fetchone()
                    assert row is not None
                    token = f"{token_prefix(kind)}_{gid}_{secret_raw}"
                    return token, _row_to_grant(row)
                except sqlite3.IntegrityError:
                    continue
        raise RuntimeError("failed to allocate unique grant id")

    def lookup(self, kind: GrantKind, token: str) -> Grant | None:
        parts = token.split("_", 2)
        if len(parts) != 3 or parts[0] != token_prefix(kind) or not parts[1] or not parts[2]:
            return None
        gid, secret = parts[1], parts[2]
        want_hash = hash_secret(secret)
        now = self._now()

        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM grants WHERE id = ? AND kind = ? AND revoked_at IS NULL",
                (gid, kind),
            ).fetchone()
            if row is None:
                return None
            grant = _row_to_grant(row)
            if not hmac.compare_digest(want_hash, grant.secret_hash):
                return None
            if grant.expires_at <= now:
                return None
            return grant

    def create_space_key(
        self,
        *,
        directory: str,
        ttl: timedelta,
        custom_key: str = "",
        note: str = "",
        max_size_mb: int = 0,
        max_total_mb: int = 0,
        max_files: int = 0,
    ) -> tuple[str, Grant]:
        """创建 Send Anywhere 风格的短读写码（默认 6 位纯数字，亦支持自定义短码），保证在有效期内无哈希冲突。"""
        now = self._now()
        now_s = _fmt_dt(now)
        expires_at = now + ttl

        with self._lock:
            for _ in range(20):
                if custom_key:
                    norm = normalize_share_key(custom_key)
                    if not norm:
                        raise ValueError("custom_key 仅支持 4~24 位字母或数字（可含空格/短横线）")
                else:
                    norm = f"{secrets.randbelow(900_000) + 100_000:06d}"

                sec_hash = hash_secret("space:" + norm)
                dup = self._conn.execute(
                    """
                    SELECT 1 FROM grants
                    WHERE kind = ? AND secret_hash = ? AND revoked_at IS NULL AND expires_at > ?
                    """,
                    (KIND_SPACE, sec_hash, now_s),
                ).fetchone()
                if dup is not None:
                    if custom_key:
                        raise ValueError("该自定义 share key 当前已被另一个有效空间占用，请更换或先吊销旧授权")
                    continue

                hint = mask_share_key(norm)
                for _ in range(5):
                    gid = secrets.token_hex(4)
                    try:
                        with self._conn:
                            self._conn.execute(
                                """
                                INSERT INTO grants (
                                    id, kind, secret_hash, key_hint, passcode_hash, directory, target_file,
                                    note, max_size_mb, max_total_mb, max_files, max_downloads, blind,
                                    created_at, expires_at
                                ) VALUES (?, ?, ?, ?, '', ?, '', ?, ?, ?, ?, 0, 0, ?, ?)
                                """,
                                (
                                    gid,
                                    KIND_SPACE,
                                    sec_hash,
                                    hint,
                                    directory,
                                    note,
                                    max_size_mb,
                                    max_total_mb,
                                    max_files,
                                    now_s,
                                    _fmt_dt(expires_at),
                                ),
                            )
                        row = self._conn.execute("SELECT * FROM grants WHERE id = ?", (gid,)).fetchone()
                        assert row is not None
                        return norm, _row_to_grant(row)
                    except sqlite3.IntegrityError:
                        continue
        raise RuntimeError("failed to allocate unique space share key")

    def lookup_space_key(self, raw_key: str) -> Grant | None:
        """校验用户输入的短 share key（自动忽略空格、短横线与大小写）。"""
        norm = normalize_share_key(raw_key)
        if not norm:
            return None
        want_hash = hash_secret("space:" + norm)
        now = self._now()
        now_s = _fmt_dt(now)

        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM grants
                WHERE kind = ? AND secret_hash = ? AND revoked_at IS NULL AND expires_at > ?
                ORDER BY created_at DESC
                """,
                (KIND_SPACE, want_hash, now_s),
            ).fetchall()
            for row in rows:
                grant = _row_to_grant(row)
                if hmac.compare_digest(want_hash, grant.secret_hash) and grant.expires_at > now:
                    return grant
            return None

    def get_grant(self, grant_id: str) -> Grant | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM grants WHERE id = ?", (grant_id,)).fetchone()
            return _row_to_grant(row) if row is not None else None

    def list_grants(self, *, include_expired: bool = False) -> list[Grant]:
        now_s = _fmt_dt(self._now())
        with self._lock:
            if include_expired:
                rows = self._conn.execute(
                    "SELECT * FROM grants WHERE revoked_at IS NULL ORDER BY created_at DESC"
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM grants WHERE revoked_at IS NULL AND expires_at > ? ORDER BY created_at DESC",
                    (now_s,),
                ).fetchall()
            return [_row_to_grant(r) for r in rows]

    def list_all_grants(self, *, kind: str = "", status: str = "all") -> list[Grant]:
        """管理端查询授权列表：支持按类型与状态 (all | active | expired | revoked) 过滤。"""
        now_s = _fmt_dt(self._now())
        clauses: list[str] = []
        params: list[object] = []
        if kind:
            clauses.append("kind = ?")
            params.append(kind)
        if status == "active":
            clauses.append("revoked_at IS NULL AND expires_at > ?")
            params.append(now_s)
        elif status == "expired":
            clauses.append("revoked_at IS NULL AND expires_at <= ?")
            params.append(now_s)
        elif status == "revoked":
            clauses.append("revoked_at IS NOT NULL")

        where_sql = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        sql = f"SELECT * FROM grants{where_sql} ORDER BY created_at DESC"
        with self._lock:
            rows = self._conn.execute(sql, tuple(params)).fetchall()
            return [_row_to_grant(r) for r in rows]

    def update_grant(
        self,
        grant_id: str,
        *,
        expires_at: datetime | None = None,
        note: str | None = None,
        max_size_mb: int | None = None,
        max_total_mb: int | None = None,
        max_files: int | None = None,
        max_downloads: int | None = None,
        passcode: str | None = None,
        blind: bool | None = None,
    ) -> Grant | None:
        """原子更新授权的有效期、备注、配额或提取码（已吊销凭据禁止修改）。"""
        now = self._now()
        now_s = _fmt_dt(now)
        with self._lock:
            with self._conn:
                row = self._conn.execute("SELECT * FROM grants WHERE id = ?", (grant_id,)).fetchone()
                if row is None:
                    return None
                if row["revoked_at"] is not None:
                    raise ValueError("已吊销的授权不能修改，请重新签发")

                sets: list[str] = []
                params: list[object] = []

                if expires_at is not None:
                    if row["kind"] == KIND_SPACE and expires_at > now:
                        dup = self._conn.execute(
                            """
                            SELECT 1 FROM grants
                            WHERE kind = ? AND secret_hash = ? AND id != ?
                              AND revoked_at IS NULL AND expires_at > ?
                            """,
                            (KIND_SPACE, row["secret_hash"], grant_id, now_s),
                        ).fetchone()
                        if dup is not None:
                            raise ValueError("该短读写码当前已被另一个有效空间占用，无法延长此过期授权")
                    sets.append("expires_at = ?")
                    params.append(_fmt_dt(expires_at))

                if note is not None:
                    sets.append("note = ?")
                    params.append(note)
                if max_size_mb is not None:
                    sets.append("max_size_mb = ?")
                    params.append(max_size_mb)
                if max_total_mb is not None:
                    sets.append("max_total_mb = ?")
                    params.append(max_total_mb)
                if max_files is not None:
                    sets.append("max_files = ?")
                    params.append(max_files)
                if max_downloads is not None:
                    sets.append("max_downloads = ?")
                    params.append(max_downloads)
                if passcode is not None:
                    sets.append("passcode_hash = ?")
                    params.append(hash_passcode(passcode) if passcode else "")
                if blind is not None:
                    sets.append("blind = ?")
                    params.append(int(blind))

                if sets:
                    params.append(grant_id)
                    self._conn.execute(
                        f"UPDATE grants SET {', '.join(sets)} WHERE id = ?",
                        tuple(params),
                    )
                updated = self._conn.execute("SELECT * FROM grants WHERE id = ?", (grant_id,)).fetchone()
                assert updated is not None
                return _row_to_grant(updated)

    def delete_grant(self, grant_id: str) -> GrantKind | None:
        """彻底删除指定授权记录（无论有效、过期或已吊销）。"""
        with self._lock:
            with self._conn:
                row = self._conn.execute("SELECT kind FROM grants WHERE id = ?", (grant_id,)).fetchone()
                if row is None:
                    return None
                self._conn.execute("DELETE FROM grants WHERE id = ?", (grant_id,))
                return row["kind"]

    def revoke_grant(self, grant_id: str) -> GrantKind | None:
        now_s = _fmt_dt(self._now())
        with self._lock:
            with self._conn:
                row = self._conn.execute(
                    "SELECT kind FROM grants WHERE id = ? AND revoked_at IS NULL",
                    (grant_id,),
                ).fetchone()
                if row is None:
                    return None
                self._conn.execute(
                    "UPDATE grants SET revoked_at = ? WHERE id = ?",
                    (now_s, grant_id),
                )
                return row["kind"]

    def touch_grant(self, grant_id: str) -> None:
        now_s = _fmt_dt(self._now())
        with self._lock:
            with self._conn:
                self._conn.execute(
                    "UPDATE grants SET last_used_at = ? WHERE id = ?",
                    (now_s, grant_id),
                )

    def consume_download(self, grant_id: str) -> bool:
        """原子递增下载计数并校验 max_downloads 上限；返回 False 表示已达上限或已失效。"""
        now_s = _fmt_dt(self._now())
        with self._lock:
            with self._conn:
                cur = self._conn.execute(
                    """
                    UPDATE grants
                    SET download_count = download_count + 1, last_used_at = ?
                    WHERE id = ?
                      AND revoked_at IS NULL
                      AND expires_at > ?
                      AND (max_downloads = 0 OR download_count < max_downloads)
                    """,
                    (now_s, grant_id, now_s),
                )
                return cur.rowcount == 1

    def check_upload_quota(self, grant_id: str, pending_bytes: int) -> tuple[bool, str]:
        """校验上传授权的文件数和总流量配额（不扣减，在完成或直传签发前调用）。"""
        now = self._now()
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM grants WHERE id = ? AND revoked_at IS NULL",
                (grant_id,),
            ).fetchone()
            if row is None:
                return False, "授权不存在或已吊销"
            g = _row_to_grant(row)
            if g.expires_at <= now:
                return False, "授权已过期"
            if g.max_files > 0 and g.upload_count >= g.max_files:
                return False, f"已达到该授权的最大上传文件数上限 ({g.max_files})"
            if g.max_total_mb > 0 and (g.uploaded_bytes + max(0, pending_bytes)) > (g.max_total_mb << 20):
                return False, f"上传后将超过该授权的总容量上限 ({g.max_total_mb} MiB)"
            return True, ""

    def record_upload(self, grant_id: str, size_bytes: int) -> None:
        now_s = _fmt_dt(self._now())
        with self._lock:
            with self._conn:
                self._conn.execute(
                    """
                    UPDATE grants
                    SET upload_count = upload_count + 1,
                        uploaded_bytes = uploaded_bytes + ?,
                        last_used_at = ?
                    WHERE id = ?
                    """,
                    (max(0, size_bytes), now_s, grant_id),
                )

    # ---------- Tracked Multipart Uploads ----------

    def track_upload(self, u: TrackedUpload) -> None:
        with self._lock:
            with self._conn:
                self._conn.execute(
                    """
                    INSERT OR REPLACE INTO tracked_uploads (
                        upload_id, object_key, rel_path, grant_id,
                        expected_parts, part_size, sha256, content_type,
                        created_at, expires_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        u.upload_id,
                        u.object_key,
                        u.rel_path,
                        u.grant_id,
                        u.expected_parts,
                        u.part_size,
                        u.sha256,
                        u.content_type,
                        _fmt_dt(u.created_at),
                        _fmt_dt(u.expires_at),
                    ),
                )

    def untrack_upload(self, upload_id: str) -> None:
        with self._lock:
            with self._conn:
                self._conn.execute("DELETE FROM tracked_uploads WHERE upload_id = ?", (upload_id,))

    def get_tracked_upload(self, upload_id: str) -> TrackedUpload | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM tracked_uploads WHERE upload_id = ?",
                (upload_id,),
            ).fetchone()
            return _row_to_upload(row) if row is not None else None

    def list_tracked_uploads(self) -> dict[str, TrackedUpload]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM tracked_uploads").fetchall()
            return {r["upload_id"]: _row_to_upload(r) for r in rows}

    def list_expired_uploads(self) -> list[TrackedUpload]:
        now_s = _fmt_dt(self._now())
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM tracked_uploads WHERE expires_at <= ?",
                (now_s,),
            ).fetchall()
            return [_row_to_upload(r) for r in rows]

    # ---------- Object TTL / Retention ----------

    def schedule_expiry(self, object_path: str, expires_at: datetime) -> None:
        now_s = _fmt_dt(self._now())
        with self._lock:
            with self._conn:
                self._conn.execute(
                    """
                    INSERT OR REPLACE INTO expiring_objects (object_path, expires_at, created_at)
                    VALUES (?, ?, ?)
                    """,
                    (object_path, _fmt_dt(expires_at), now_s),
                )

    def clear_expiry(self, object_path: str) -> None:
        with self._lock:
            with self._conn:
                self._conn.execute(
                    "DELETE FROM expiring_objects WHERE object_path = ?",
                    (object_path,),
                )

    def list_due_expiring_objects(self, limit: int = 200) -> list[ExpiringObject]:
        now_s = _fmt_dt(self._now())
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM expiring_objects WHERE expires_at <= ? LIMIT ?",
                (now_s, limit),
            ).fetchall()
            out: list[ExpiringObject] = []
            for r in rows:
                exp = _parse_dt(r["expires_at"])
                cre = _parse_dt(r["created_at"])
                assert exp is not None and cre is not None
                out.append(ExpiringObject(object_path=r["object_path"], expires_at=exp, created_at=cre))
            return out

    def get_expiry(self, object_path: str) -> ExpiringObject | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM expiring_objects WHERE object_path = ?",
                (object_path,),
            ).fetchone()
            if row is None:
                return None
            exp = _parse_dt(row["expires_at"])
            cre = _parse_dt(row["created_at"])
            assert exp is not None and cre is not None
            return ExpiringObject(object_path=row["object_path"], expires_at=exp, created_at=cre)

    def get_expiries_for_paths(self, paths: list[str]) -> dict[str, ExpiringObject]:
        if not paths:
            return {}
        out: dict[str, ExpiringObject] = {}
        with self._lock:
            for start in range(0, len(paths), 400):
                chunk = paths[start : start + 400]
                placeholders = ",".join("?" for _ in chunk)
                rows = self._conn.execute(
                    f"SELECT * FROM expiring_objects WHERE object_path IN ({placeholders})",
                    tuple(chunk),
                ).fetchall()
                for r in rows:
                    exp = _parse_dt(r["expires_at"])
                    cre = _parse_dt(r["created_at"])
                    assert exp is not None and cre is not None
                    out[r["object_path"]] = ExpiringObject(
                        object_path=r["object_path"], expires_at=exp, created_at=cre
                    )
        return out

    def list_expiring_objects(self, *, prefix: str = "", limit: int = 500) -> list[ExpiringObject]:
        """列出已计划自动过期的文件（按最近到期排序；使用精确半开区间匹配目录前缀，无 LIKE 通配符漏洞）。"""
        lim = max(1, min(limit, 2000))
        with self._lock:
            if prefix:
                lo = prefix + "/"
                hi = prefix + "0"  # ord('/') + 1 == ord('0')
                rows = self._conn.execute(
                    """
                    SELECT * FROM expiring_objects
                    WHERE object_path = ? OR (object_path >= ? AND object_path < ?)
                    ORDER BY expires_at ASC, object_path ASC
                    LIMIT ?
                    """,
                    (prefix, lo, hi, lim),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM expiring_objects ORDER BY expires_at ASC, object_path ASC LIMIT ?",
                    (lim,),
                ).fetchall()
            out: list[ExpiringObject] = []
            for r in rows:
                exp = _parse_dt(r["expires_at"])
                cre = _parse_dt(r["created_at"])
                assert exp is not None and cre is not None
                out.append(ExpiringObject(object_path=r["object_path"], expires_at=exp, created_at=cre))
            return out

    def clear_expiry_prefix(self, directory: str) -> int:
        """清除指定目录及其全部子路径下的过期计划。"""
        with self._lock:
            with self._conn:
                if not directory:
                    return self._conn.execute("DELETE FROM expiring_objects").rowcount
                lo = directory + "/"
                hi = directory + "0"
                return self._conn.execute(
                    "DELETE FROM expiring_objects WHERE object_path = ? OR (object_path >= ? AND object_path < ?)",
                    (directory, lo, hi),
                ).rowcount

    def move_expiry(self, src_path: str, dst_path: str) -> None:
        """文件移动/重命名时同步迁移其过期计划；若源文件永久保留则清除目标旧计划。"""
        if src_path == dst_path:
            return
        with self._lock:
            with self._conn:
                row = self._conn.execute(
                    "SELECT expires_at, created_at FROM expiring_objects WHERE object_path = ?",
                    (src_path,),
                ).fetchone()
                self._conn.execute(
                    "DELETE FROM expiring_objects WHERE object_path IN (?, ?)",
                    (src_path, dst_path),
                )
                if row is not None:
                    self._conn.execute(
                        "INSERT INTO expiring_objects (object_path, expires_at, created_at) VALUES (?, ?, ?)",
                        (dst_path, row["expires_at"], row["created_at"]),
                    )

    # ---------- Grant path migration (move/rename) ----------

    def rebase_grants(self, src: str, dst: str, *, is_dir: bool) -> int:
        """目录/文件移动后同步改写未吊销授权绑定的路径；返回受影响授权数。"""
        if not src or src == dst:
            return 0
        changed = 0
        with self._lock:
            with self._conn:
                rows = self._conn.execute(
                    "SELECT id, directory, target_file FROM grants WHERE revoked_at IS NULL"
                ).fetchall()
                for r in rows:
                    d, t = r["directory"], r["target_file"]
                    nd, nt = d, t
                    if is_dir:
                        if d == src or d.startswith(src + "/"):
                            nd = dst + d[len(src):]
                        if t and t.startswith(src + "/"):
                            nt = dst + t[len(src):]
                    elif t == src:
                        nt = dst
                        nd = dst.rsplit("/", 1)[0] if "/" in dst else ""
                    if (nd, nt) != (d, t):
                        self._conn.execute(
                            "UPDATE grants SET directory = ?, target_file = ? WHERE id = ?",
                            (nd, nt, r["id"]),
                        )
                        changed += 1
        return changed

    def count_grants_under(self, path: str, *, is_dir: bool) -> int:
        n = 0
        for g in self.list_grants():
            if is_dir:
                if g.directory == path or g.directory.startswith(path + "/"):
                    n += 1
            elif g.target_file == path:
                n += 1
        return n

    # ---------- Admin web sessions ----------

    def create_admin_session(self, nonce: str, expires_at: datetime) -> None:
        now_s = _fmt_dt(self._now())
        with self._lock:
            with self._conn:
                self._conn.execute(
                    "DELETE FROM admin_sessions WHERE expires_at <= ?", (now_s,)
                )
                self._conn.execute(
                    "INSERT OR REPLACE INTO admin_sessions (nonce, created_at, expires_at) VALUES (?, ?, ?)",
                    (nonce, now_s, _fmt_dt(expires_at)),
                )

    def admin_session_valid(self, nonce: str) -> bool:
        now_s = _fmt_dt(self._now())
        with self._lock:
            row = self._conn.execute(
                "SELECT 1 FROM admin_sessions WHERE nonce = ? AND expires_at > ?",
                (nonce, now_s),
            ).fetchone()
            return row is not None

    def revoke_admin_session(self, nonce: str) -> None:
        with self._lock:
            with self._conn:
                self._conn.execute("DELETE FROM admin_sessions WHERE nonce = ?", (nonce,))

    # ---------- Audit Logs ----------

    def record_audit(
        self,
        *,
        actor_role: str,
        key_id: str,
        action: str,
        target_path: str = "",
        detail: str = "",
        client_ip: str = "",
        ok: bool = True,
    ) -> None:
        now_s = _fmt_dt(self._now())
        with self._lock:
            with self._conn:
                self._conn.execute(
                    """
                    INSERT INTO audit_logs (ts, actor_role, key_id, client_ip, action, target_path, detail, ok)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (now_s, actor_role, key_id, client_ip, action, target_path, detail[:500], int(ok)),
                )

    def query_audit_logs(self, *, limit: int = 50, action: str = "") -> list[AuditRecord]:
        lim = max(1, min(limit, 500))
        with self._lock:
            if action:
                rows = self._conn.execute(
                    "SELECT * FROM audit_logs WHERE action = ? ORDER BY id DESC LIMIT ?",
                    (action, lim),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?",
                    (lim,),
                ).fetchall()
            out: list[AuditRecord] = []
            for r in rows:
                ts = _parse_dt(r["ts"])
                assert ts is not None
                out.append(
                    AuditRecord(
                        id=r["id"],
                        ts=ts,
                        actor_role=r["actor_role"],
                        key_id=r["key_id"],
                        client_ip=r["client_ip"],
                        action=r["action"],
                        target_path=r["target_path"],
                        detail=r["detail"],
                        ok=bool(r["ok"]),
                    )
                )
            return out

    # ---------- Maintenance ----------

    def purge_expired_records(self, *, audit_keep_days: int = 90) -> tuple[int, int]:
        """清理过期已久（>7天）的授权记录和过老的审计日志。"""
        now = self._now()
        grant_cutoff = _fmt_dt(now - timedelta(days=7))
        audit_cutoff = _fmt_dt(now - timedelta(days=audit_keep_days))
        with self._lock:
            with self._conn:
                c1 = self._conn.execute(
                    "DELETE FROM grants WHERE expires_at <= ? OR (revoked_at IS NOT NULL AND revoked_at <= ?)",
                    (grant_cutoff, grant_cutoff),
                ).rowcount
                c2 = self._conn.execute(
                    "DELETE FROM audit_logs WHERE ts <= ?",
                    (audit_cutoff,),
                ).rowcount
                self._conn.execute("DELETE FROM admin_sessions WHERE expires_at <= ?", (_fmt_dt(now),))
                return c1, c2
