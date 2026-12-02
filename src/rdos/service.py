"""rDOS 核心业务逻辑：权限隔离、直传与分片规划、自动 ETag 合并、断点续传、配额与生命周期治理。"""

from __future__ import annotations

import hashlib
import re
import shlex
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from .auth import ROLE_DROP, ROLE_POWER, ROLE_SHARE, ROLE_SPACE, ROLE_UPLOADER, AuthInfo
from .config import Config
from .objectstore import (
    Entry,
    FileInfo,
    ObjectNotFoundError,
    ObjectStore,
    ObjectTooLargeError,
    PartInfo,
    PendingUpload,
)
from .paths import (
    BadPathError,
    base_name,
    clean_dir_path,
    clean_file_path,
    content_disposition,
    dir_name,
    human_size,
    join_dir_path,
    join_file_path,
    key_within,
)
from .store import (
    KIND_DROP,
    KIND_SHARE,
    KIND_SPACE,
    KIND_UPLOAD,
    AuditRecord,
    ExpiringObject,
    Grant,
    GrantKind,
    Store,
    TrackedUpload,
    utc_now,
)

MIN_PART_SIZE = 5 << 20        # 5 MiB
MAX_PART_SIZE = 5 << 30        # 5 GiB
MAX_PARTS = 10_000
DIRECT_PUT_MAX = 5 << 30       # 5 GiB
DEFAULT_PART_SIZE = 64 << 20   # 64 MiB
MAX_PRESIGN_MINUTES = 10_080   # 7 days
MAX_GRANT_MINUTES = 43_200     # 30 days
MAX_ADMIN_GRANT_MINUTES = 525_600  # 365 days
MAX_OBJECT_EXPIRY_DAYS = 3650  # 10 years
MAX_PRESIGN_BATCH = 200
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


class ServiceError(Exception):
    """面向调用者的友好业务异常基类。"""


class PermissionDeniedError(ServiceError):
    """权限不足。"""


class NotFoundError(ServiceError):
    """目标文件或资源不存在。"""


class ConflictError(ServiceError):
    """目标已存在或状态冲突。"""


class QuotaExceededError(ServiceError):
    """超出大小、数量或下载次数上限。"""


class ValidationError(ServiceError):
    """请求参数不合法。"""


@dataclass(frozen=True)
class ListResult:
    path: str
    entries: list[Entry]
    truncated: bool
    next_token: str = ""


@dataclass(frozen=True)
class PlanUploadArgs:
    directory: str = ""
    filename: str = ""
    size_bytes: int = 0
    expires_minutes: int = 1440
    part_size_mb: int = 0
    content_type: str = ""
    allow_overwrite: bool = False
    on_conflict: str = "error"  # "error" | "overwrite" | "rename"
    sha256: str = ""
    retain_days: int = 0


@dataclass(frozen=True)
class UploadPlan:
    mode: str  # "direct" | "multipart"
    path: str
    expires_at: datetime
    instructions: str
    url: str = ""
    upload_id: str = ""
    part_size: int = 0
    part_count: int = 0
    part_urls: list[str] = field(default_factory=list)
    required_headers: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class PartURL:
    part: int
    url: str


@dataclass(frozen=True)
class ResumePlan:
    path: str
    upload_id: str
    expected_parts: int
    part_size: int
    uploaded_parts: list[PartInfo]
    missing_part_numbers: list[int]
    next_batch_urls: list[PartURL]
    ready_to_complete: bool


@dataclass(frozen=True)
class GrantInfo:
    id: str
    kind: GrantKind
    directory: str
    target_file: str
    note: str
    key_hint: str
    has_passcode: bool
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
    last_used_at: datetime | None = None


def to_grant_info(g: Grant) -> GrantInfo:
    return GrantInfo(
        id=g.id,
        kind=g.kind,
        directory=g.directory,
        target_file=g.target_file,
        note=g.note,
        key_hint=g.key_hint,
        has_passcode=g.has_passcode,
        max_size_mb=g.max_size_mb,
        max_total_mb=g.max_total_mb,
        max_files=g.max_files,
        max_downloads=g.max_downloads,
        blind=g.blind,
        download_count=g.download_count,
        upload_count=g.upload_count,
        uploaded_bytes=g.uploaded_bytes,
        created_at=g.created_at,
        expires_at=g.expires_at,
        last_used_at=g.last_used_at,
    )


def plan_multipart(size: int, part_size_mb: int = 0) -> tuple[int, int]:
    max_object = MAX_PART_SIZE * MAX_PARTS
    if size <= 0:
        raise ValidationError("分片上传需要准确的 size_bytes (>0)")
    if size > max_object:
        raise ValidationError(f"文件超过最大对象体积 (约 {human_size(max_object)})")

    if part_size_mb > 0:
        part_size = part_size_mb << 20
    else:
        part_size = DEFAULT_PART_SIZE
        while part_size * MAX_PARTS < size and part_size < MAX_PART_SIZE:
            part_size *= 2
        if part_size > MAX_PART_SIZE or part_size * MAX_PARTS < size:
            need = (size + MAX_PARTS - 1) // MAX_PARTS
            part_size = ((need + (1 << 20) - 1) // (1 << 20)) * (1 << 20)

    if part_size < MIN_PART_SIZE or part_size > MAX_PART_SIZE:
        raise ValidationError("分片大小须在 5MiB ~ 5GiB 之间")

    count = (size + part_size - 1) // part_size
    if count > MAX_PARTS:
        raise ValidationError(f"分片数量超过上限 {MAX_PARTS}, 请增大 part_size_mb")
    return part_size, count


def _validate_sha256(raw: str) -> str:
    s = (raw or "").strip().lower()
    if not s:
        return ""
    if not _SHA256_RE.match(s):
        raise ValidationError("sha256 必须是 64 位十六进制字符串")
    return s


class Service:
    """rDOS 核心应用服务。"""

    def __init__(
        self,
        cfg: Config,
        store: Store,
        object_store: ObjectStore,
        *,
        now_fn: Callable[[], datetime] = utc_now,
    ) -> None:
        self.cfg = cfg
        self.store = store
        self.os = object_store
        self.now = now_fn

    def _full_key(self, path: str) -> str:
        return self.cfg.root_prefix + path

    def _require_power(self, auth: AuthInfo) -> None:
        if auth.role != ROLE_POWER:
            raise PermissionDeniedError("仅 poweruser (API key) 可执行此操作")

    def _require_manage(self, auth: AuthInfo) -> None:
        if auth.role not in (ROLE_POWER, ROLE_SPACE):
            raise PermissionDeniedError("当前凭据无文件管理（删除/移动/重命名/复制）权限")

    def _audit(
        self,
        auth: AuthInfo,
        action: str,
        target_path: str = "",
        detail: str = "",
        *,
        ok: bool = True,
    ) -> None:
        try:
            self.store.record_audit(
                actor_role=auth.role,
                key_id=auth.key_id or auth.role,
                client_ip=auth.client_ip,
                action=action,
                target_path=target_path,
                detail=detail,
                ok=ok,
            )
        except Exception:
            pass

    # ---------- 严格路径与作用域映射（消除歧义与越权） ----------

    def abs_dir_path(self, auth: AuthInfo, user_dir: str) -> str:
        try:
            if auth.role == ROLE_POWER or not auth.scope:
                return clean_dir_path(user_dir)
            return join_dir_path(auth.scope, user_dir)
        except BadPathError as exc:
            raise ValidationError(f"目录路径无效: {exc}") from exc

    def abs_file_path(self, auth: AuthInfo, user_file: str) -> str:
        try:
            if auth.role == ROLE_POWER or not auth.scope:
                return clean_file_path(user_file)
            abs_p = join_file_path(auth.scope, user_file)
        except BadPathError as exc:
            raise ValidationError(f"文件路径无效: {exc}") from exc
        if not key_within(auth.scope, abs_p):
            raise PermissionDeniedError("路径超出授权目录范围")
        return abs_p

    @staticmethod
    def rel_path(auth: AuthInfo, abs_p: str) -> str:
        if auth.role == ROLE_POWER or not auth.scope:
            return abs_p
        if abs_p == auth.scope:
            return ""
        prefix = auth.scope + "/"
        if abs_p.startswith(prefix):
            return abs_p[len(prefix) :]
        return abs_p

    # ---------- 浏览与查询 ----------

    def list_files(
        self,
        auth: AuthInfo,
        path: str = "",
        *,
        recursive: bool = False,
        max_keys: int = 200,
        cont_token: str = "",
        query: str = "",
    ) -> ListResult:
        if max_keys <= 0 or max_keys > 1000:
            max_keys = 200
        if auth.grant is not None and auth.grant.blind:
            raise PermissionDeniedError("当前为盲投上传授权，不允许列出目录内容")
        if auth.grant is not None and auth.grant.is_single_file:
            # 单文件分享仅允许看到该文件本身
            try:
                fi = self.os.head(auth.grant.target_file)
            except ObjectNotFoundError:
                return ListResult(path="", entries=[], truncated=False, next_token="")
            entry = Entry(
                name=base_name(fi.path),
                path=base_name(fi.path),
                is_dir=False,
                size=fi.size,
                mtime=fi.mtime,
            )
            return ListResult(path="", entries=[entry], truncated=False, next_token="")

        abs_dir = self.abs_dir_path(auth, path)
        entries, next_tok = self.os.list(
            abs_dir,
            recursive=recursive,
            max_keys=max_keys,
            cont_token=cont_token,
        )
        q_lower = query.strip().lower()
        out: list[Entry] = []
        for e in entries:
            if auth.scope and not key_within(auth.scope, e.path):
                continue
            rel = self.rel_path(auth, e.path)
            if q_lower and q_lower not in e.name.lower() and q_lower not in rel.lower():
                continue
            out.append(
                Entry(
                    name=e.name,
                    path=rel,
                    is_dir=e.is_dir,
                    size=e.size,
                    mtime=e.mtime,
                )
            )
        return ListResult(
            path=self.rel_path(auth, abs_dir),
            entries=out,
            truncated=bool(next_tok),
            next_token=next_tok,
        )

    def stat_file(self, auth: AuthInfo, path: str) -> FileInfo:
        if auth.grant is not None and auth.grant.is_single_file:
            target = auth.grant.target_file
            req_name = base_name(path.strip()) if path.strip() else base_name(target)
            if req_name != base_name(target):
                raise NotFoundError(f"文件不存在: {path}")
            abs_p = target
        else:
            abs_p = self.abs_file_path(auth, path)

        try:
            fi = self.os.head(abs_p)
        except ObjectNotFoundError as exc:
            raise NotFoundError(f"文件不存在: {path}") from exc

        rel = base_name(fi.path) if (auth.grant and auth.grant.is_single_file) else self.rel_path(auth, fi.path)
        return FileInfo(
            path=rel,
            size=fi.size,
            etag=fi.etag,
            content_type=fi.content_type,
            mtime=fi.mtime,
            metadata=fi.metadata,
        )

    # ---------- 小文件内联读写（免 curl，适合 Agent 传配置/文本/JSON/脚本） ----------

    def read_text_file(
        self,
        auth: AuthInfo,
        path: str,
        *,
        max_bytes: int | None = None,
    ) -> tuple[str, FileInfo]:
        if auth.grant is not None and auth.grant.blind:
            raise PermissionDeniedError("盲投授权不支持读取文件内容")
        if auth.grant is not None and auth.grant.is_single_file:
            # 单文件授权强制绑定目标：绝不按任意入参做目录相对拼接读到兄弟文件
            target = auth.grant.target_file
            req_name = base_name(path.strip()) if path.strip() else base_name(target)
            if req_name != base_name(target):
                raise NotFoundError(f"文件不存在: {path}")
            abs_p = target
        else:
            abs_p = self.abs_file_path(auth, path)
        cap = min(max_bytes or self.cfg.inline_text_max_bytes, self.cfg.inline_text_max_bytes)
        try:
            raw, fi = self.os.get_bytes(abs_p, max_bytes=cap)
        except ObjectNotFoundError as exc:
            raise NotFoundError(f"文件不存在: {path}") from exc
        except ObjectTooLargeError as exc:
            raise QuotaExceededError(str(exc)) from exc
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValidationError("目标文件不是有效的 UTF-8 文本，请改用 get_download_url 下载") from exc
        return text, FileInfo(
            path=self.rel_path(auth, fi.path),
            size=fi.size,
            etag=fi.etag,
            content_type=fi.content_type,
            mtime=fi.mtime,
            metadata=fi.metadata,
        )

    def write_text_file(
        self,
        auth: AuthInfo,
        directory: str,
        filename: str,
        content: str,
        *,
        content_type: str = "text/plain; charset=utf-8",
        allow_overwrite: bool = False,
        retain_days: int = 0,
    ) -> FileInfo:
        if auth.role not in (ROLE_POWER, ROLE_UPLOADER, ROLE_DROP, ROLE_SPACE):
            raise PermissionDeniedError("当前身份不允许写入文件")
        if retain_days < 0 or retain_days > 365:
            raise ValidationError("retain_days 须在 0~365 之间")
        data = content.encode("utf-8")
        if len(data) > self.cfg.inline_text_max_bytes:
            raise QuotaExceededError(
                f"内联写入大小 ({human_size(len(data))}) 超过上限 {human_size(self.cfg.inline_text_max_bytes)}，请使用 request_upload 直传"
            )

        abs_dir = self.abs_dir_path(auth, directory)
        try:
            abs_p = join_file_path(abs_dir, filename)
        except BadPathError as exc:
            raise ValidationError(f"filename 无效: {exc}") from exc
        if auth.scope and not key_within(auth.scope, abs_p):
            raise PermissionDeniedError("路径超出授权目录范围")

        if auth.grant is not None:
            if auth.grant.max_size_mb > 0 and len(data) > (auth.grant.max_size_mb << 20):
                raise QuotaExceededError(f"文件大小超过上传授权上限 ({auth.grant.max_size_mb} MiB)")
            ok, reason = self.store.check_upload_quota(auth.grant.id, len(data))
            if not ok:
                raise QuotaExceededError(reason)

        if not allow_overwrite and self.os.exists(abs_p):
            raise ConflictError(f"目标已存在: {self.rel_path(auth, abs_p)} (如需覆盖请传 allow_overwrite=true)")

        digest = hashlib.sha256(data).hexdigest()
        fi = self.os.put_bytes(
            abs_p,
            data,
            content_type=content_type or "text/plain; charset=utf-8",
            metadata={"sha256": digest},
        )
        if auth.grant is not None:
            self.store.record_upload(auth.grant.id, len(data))
        if retain_days > 0:
            self.store.schedule_expiry(abs_p, self.now() + timedelta(days=retain_days))
        elif allow_overwrite:
            self.store.clear_expiry(abs_p)

        self._audit(auth, "write_text_file", abs_p, f"size={len(data)} sha256={digest[:12]}")
        return FileInfo(
            path=self.rel_path(auth, fi.path),
            size=fi.size,
            etag=fi.etag,
            content_type=fi.content_type,
            mtime=fi.mtime,
            metadata=fi.metadata,
        )

    def _auto_rename_if_exists(self, abs_p: str) -> str:
        """同名冲突时自动追加 (1), (2)... 后缀（适配移动端连拍/重复传同名文件场景）。"""
        if not self.os.exists(abs_p):
            return abs_p
        parent = dir_name(abs_p)
        fname = base_name(abs_p)
        dot = fname.rfind(".")
        if dot > 0:
            stem, ext = fname[:dot], fname[dot:]
        else:
            stem, ext = fname, ""
        for idx in range(1, 100):
            cand_name = f"{stem} ({idx}){ext}"
            cand = f"{parent}/{cand_name}" if parent else cand_name
            if not self.os.exists(cand):
                return cand
        raise ConflictError(f"同名文件过多，无法自动重命名: {fname}")

    def create_directory(self, auth: AuthInfo, path: str) -> str:
        """在授权范围内创建空目录占位对象（key 以 '/' 结尾，0 字节）。"""
        if auth.role not in (ROLE_POWER, ROLE_UPLOADER, ROLE_SPACE):
            raise PermissionDeniedError("当前身份不允许创建目录")
        try:
            rel_clean = clean_dir_path(path)
        except BadPathError as exc:
            raise ValidationError(f"目录路径无效: {exc}") from exc
        if not rel_clean:
            raise ValidationError("目录名不能为空")
        abs_dir = self.abs_dir_path(auth, rel_clean)
        if auth.scope and not key_within(auth.scope, abs_dir):
            raise PermissionDeniedError("路径超出授权目录范围")
        self.os.put_bytes(abs_dir + "/", b"", content_type="application/x-directory")
        self._audit(auth, "create_directory", abs_dir)
        return self.rel_path(auth, abs_dir)

    # ---------- 上传规划、断点续传、合并与放弃 ----------

    def plan_upload(self, auth: AuthInfo, args: PlanUploadArgs) -> UploadPlan:
        if auth.role not in (ROLE_POWER, ROLE_UPLOADER, ROLE_DROP, ROLE_SPACE):
            raise PermissionDeniedError("当前身份不允许上传文件")

        expires_minutes = args.expires_minutes if args.expires_minutes > 0 else 1440
        if expires_minutes > MAX_PRESIGN_MINUTES:
            raise ValidationError(f"expires_minutes 最长 {MAX_PRESIGN_MINUTES} (7 天)")
        if args.size_bytes < 0:
            raise ValidationError("size_bytes 不能为负")
        if args.retain_days < 0 or args.retain_days > 365:
            raise ValidationError("retain_days 须在 0~365 之间")
        if not args.filename.strip():
            raise ValidationError("filename 不能为空")
        sha256 = _validate_sha256(args.sha256)

        abs_dir = self.abs_dir_path(auth, args.directory)
        try:
            abs_p = join_file_path(abs_dir, args.filename)
        except BadPathError as exc:
            raise ValidationError(f"filename 无效: {exc}") from exc
        if auth.scope and not key_within(auth.scope, abs_p):
            raise PermissionDeniedError("路径超出授权目录范围")

        # 校验受限上传 key / 投放链接的大小与配额限制
        has_size_cap = auth.grant is not None and auth.grant.max_size_mb > 0
        if has_size_cap:
            assert auth.grant is not None
            if args.size_bytes <= 0:
                raise ValidationError(
                    f"当前上传授权限制单文件 ≤ {auth.grant.max_size_mb} MiB，必须提供准确的 size_bytes"
                )
            if args.size_bytes > (auth.grant.max_size_mb << 20):
                raise QuotaExceededError(
                    f"文件大小 ({human_size(args.size_bytes)}) 超过上传授权上限 ({auth.grant.max_size_mb} MiB)"
                )
        if auth.grant is not None:
            ok, reason = self.store.check_upload_quota(auth.grant.id, args.size_bytes)
            if not ok:
                raise QuotaExceededError(reason)

        conflict_policy = "overwrite" if args.allow_overwrite else (args.on_conflict or "error")
        if conflict_policy not in ("error", "overwrite", "rename"):
            raise ValidationError("on_conflict 仅支持 error | overwrite | rename")
        if conflict_policy == "rename":
            abs_p = self._auto_rename_if_exists(abs_p)
        elif conflict_policy == "error" and self.os.exists(abs_p):
            raise ConflictError(
                f"目标已存在: {self.rel_path(auth, abs_p)} (如需覆盖请传 allow_overwrite=true)"
            )

        ttl_seconds = expires_minutes * 60
        expires_at = self.now() + timedelta(seconds=ttl_seconds)
        user_path = self.rel_path(auth, abs_p)
        meta = {"sha256": sha256} if sha256 else None

        # 1) 单链接直传（修复原版 size_bytes == 0 必然报错的 Bug！）
        if 0 <= args.size_bytes <= DIRECT_PUT_MAX and args.part_size_mb == 0:
            # 当受限授权设置了大小上限时，把 ContentLength 签入预签名头，防绕过
            signed_len = args.size_bytes if has_size_cap else None
            url = self.os.presign_put(
                abs_p,
                ttl_seconds,
                content_type=args.content_type,
                content_length=signed_len,
                metadata=meta,
            )
            req_headers: dict[str, str] = {}
            if args.content_type:
                req_headers["Content-Type"] = args.content_type
            if sha256:
                req_headers["x-amz-meta-sha256"] = sha256
            if signed_len is not None:
                req_headers["Content-Length"] = str(signed_len)

            # 精确拼接 curl 请求头，避免传入 content_type 时触发 403 SignatureDoesNotMatch
            hdr_flags = "".join(
                f" -H {shlex.quote(f'{k}: {v}')}"
                for k, v in req_headers.items()
                if k != "Content-Length"
            )
            curl_cmd = f"curl -fS -X PUT -T '<本地文件>'{hdr_flags} {shlex.quote(url)}"
            extra_note = (
                f"\n注意：本次链接已签名校验精确文件大小 ({signed_len} 字节)，本地文件字节数必须与 size_bytes 一致。"
                if signed_len is not None
                else ""
            )
            if args.retain_days > 0:
                self.store.schedule_expiry(abs_p, self.now() + timedelta(days=args.retain_days))
            elif args.allow_overwrite:
                self.store.clear_expiry(abs_p)
            if auth.grant is not None:
                self.store.record_upload(auth.grant.id, args.size_bytes)

            self._audit(auth, "request_upload", abs_p, f"mode=direct size={args.size_bytes}")
            return UploadPlan(
                mode="direct",
                path=user_path,
                url=url,
                expires_at=expires_at,
                required_headers=req_headers,
                instructions=(
                    f"单链接直传 (≤5GiB)。执行：\n\n"
                    f"    {curl_cmd}\n"
                    f"{extra_note}\n"
                    f"上传完成后可用 stat_file 验证。"
                ),
            )

        # 2) 分片直传（>5GiB 或显式指定 part_size_mb）
        part_size, count = plan_multipart(args.size_bytes, args.part_size_mb)
        upload_id = self.os.create_mpu(abs_p, content_type=args.content_type, metadata=meta)

        # 仅在 count <= 200 时批量签发；>200 片按需用 get_part_upload_urls / resume_upload 分批取链，杜绝万次空签
        part_urls: list[str] = []
        if count <= MAX_PRESIGN_BATCH:
            try:
                for part_no in range(1, count + 1):
                    part_urls.append(self.os.presign_part(abs_p, upload_id, part_no, ttl_seconds))
            except Exception:
                try:
                    self.os.abort_mpu(abs_p, upload_id)
                except Exception:
                    pass
                raise

        grant_id = auth.grant.id if auth.grant is not None else "power"
        self.store.track_upload(
            TrackedUpload(
                upload_id=upload_id,
                object_key=self._full_key(abs_p),
                rel_path=abs_p,
                grant_id=grant_id,
                expected_parts=count,
                part_size=part_size,
                sha256=sha256,
                content_type=args.content_type,
                created_at=self.now(),
                expires_at=expires_at + timedelta(hours=1),
            )
        )
        if args.retain_days > 0:
            self.store.schedule_expiry(abs_p, self.now() + timedelta(days=args.retain_days))
        elif conflict_policy == "overwrite":
            self.store.clear_expiry(abs_p)

        batch_hint = (
            ""
            if count <= MAX_PRESIGN_BATCH
            else f"\n注意：分片共 {count} 片（>{MAX_PRESIGN_BATCH}），本响应未附带全部 URL，请分批调用 get_part_upload_urls 或 resume_upload 获取。\n"
        )
        instructions = (
            f"分片直传，共 {count} 片，每片 {human_size(part_size)}（最后一片可小于此值）。\n"
            f"无需物理 split 占双倍磁盘，推荐以下任一跨平台（Linux/macOS 通用）方式：\n\n"
            f"方式 A（推荐，配套 CLI 并行断点续传）：\n"
            f"    rdos upload '<本地文件>' {shlex.quote(user_path)}\n\n"
            f"方式 B（免落盘流式 PUT，按偏移直接上传第 N 片，N 从 1 开始）：\n"
            f"    python3 -c \"import urllib.request,sys; f=open(sys.argv[1],'rb'); f.seek((int(sys.argv[2])-1)*{part_size}); "
            f"data=f.read({part_size}); req=urllib.request.Request(sys.argv[3], data=data, method='PUT'); "
            f"req.add_header('Content-Length', str(len(data))); r=urllib.request.urlopen(req); print(r.status, r.headers.get('ETag'))\" "
            f"'<本地文件>' 1 '<URL_1>'\n\n"
            f"合并上传：全部上传后直接调用 complete_upload（etags 可省略，服务端会自动从对象存储校验并拉取所有分片 ETag！）。\n"
            f"断点续传：中断后调用 resume_upload 一步查看进度并获取缺失分片链接。\n"
            f"放弃上传：请调用 abort_upload 清理已传分片，避免产生存储费。"
            f"{batch_hint}"
        )

        self._audit(
            auth,
            "request_upload",
            abs_p,
            f"mode=multipart size={args.size_bytes} parts={count} upload_id={upload_id[:16]}",
        )
        return UploadPlan(
            mode="multipart",
            path=user_path,
            upload_id=upload_id,
            part_size=part_size,
            part_count=count,
            part_urls=part_urls,
            expires_at=expires_at,
            instructions=instructions,
        )

    def _resolve_upload_path(
        self,
        auth: AuthInfo,
        directory: str,
        filename: str,
        upload_id: str,
    ) -> tuple[str, TrackedUpload | None]:
        if not upload_id or len(upload_id) > 256:
            raise ValidationError("upload_id 无效")
        abs_dir = self.abs_dir_path(auth, directory)
        try:
            abs_p = join_file_path(abs_dir, filename)
        except BadPathError as exc:
            raise ValidationError(f"filename 无效: {exc}") from exc
        if auth.scope and not key_within(auth.scope, abs_p):
            raise PermissionDeniedError("路径超出授权目录范围")

        tracked = self.store.get_tracked_upload(upload_id)
        if tracked is not None:
            if tracked.object_key != self._full_key(abs_p):
                raise ValidationError(
                    f"upload_id 属于另一个路径 ({self.rel_path(auth, tracked.rel_path)})，与当前参数不符"
                )
            if auth.role != ROLE_POWER and auth.grant is not None and tracked.grant_id != auth.grant.id:
                raise PermissionDeniedError("该 upload_id 不属于当前授权凭据")
        return abs_p, tracked

    def list_parts(
        self,
        auth: AuthInfo,
        directory: str,
        filename: str,
        upload_id: str,
    ) -> list[PartInfo]:
        abs_p, _ = self._resolve_upload_path(auth, directory, filename, upload_id)
        try:
            return self.os.list_parts(abs_p, upload_id)
        except ObjectNotFoundError as exc:
            raise NotFoundError(f"分片上传会话不存在: {upload_id}") from exc

    def get_part_urls(
        self,
        auth: AuthInfo,
        directory: str,
        filename: str,
        upload_id: str,
        part_numbers: list[int],
        *,
        expires_minutes: int = 360,
    ) -> list[PartURL]:
        abs_p, _ = self._resolve_upload_path(auth, directory, filename, upload_id)
        if expires_minutes <= 0 or expires_minutes > MAX_PRESIGN_MINUTES:
            expires_minutes = 360
        if not part_numbers or len(part_numbers) > MAX_PRESIGN_BATCH:
            raise ValidationError(f"part_numbers 须为 1~{MAX_PRESIGN_BATCH} 个")
        ttl = expires_minutes * 60
        out: list[PartURL] = []
        for n in part_numbers:
            if n < 1 or n > MAX_PARTS:
                raise ValidationError(f"分片号 {n} 超出范围 1~{MAX_PARTS}")
            out.append(PartURL(part=n, url=self.os.presign_part(abs_p, upload_id, n, ttl)))
        return out

    def resume_upload(
        self,
        auth: AuthInfo,
        directory: str,
        filename: str,
        upload_id: str,
        *,
        batch_size: int = 50,
        expires_minutes: int = 360,
    ) -> ResumePlan:
        abs_p, tracked = self._resolve_upload_path(auth, directory, filename, upload_id)
        if batch_size <= 0 or batch_size > MAX_PRESIGN_BATCH:
            batch_size = 50
        if expires_minutes <= 0 or expires_minutes > MAX_PRESIGN_MINUTES:
            expires_minutes = 360

        try:
            uploaded = sorted(self.os.list_parts(abs_p, upload_id), key=lambda p: p.number)
        except ObjectNotFoundError as exc:
            raise NotFoundError(f"分片上传会话不存在: {upload_id}") from exc

        expected_parts = tracked.expected_parts if tracked is not None else 0
        part_size = tracked.part_size if tracked is not None else 0
        done_nums = {p.number for p in uploaded}

        missing: list[int] = []
        if expected_parts > 0:
            missing = [n for n in range(1, expected_parts + 1) if n not in done_nums]

        next_urls: list[PartURL] = []
        ttl = expires_minutes * 60
        for n in missing[:batch_size]:
            next_urls.append(PartURL(part=n, url=self.os.presign_part(abs_p, upload_id, n, ttl)))

        ready = (expected_parts > 0 and len(missing) == 0) or (expected_parts == 0 and len(uploaded) > 0)
        return ResumePlan(
            path=self.rel_path(auth, abs_p),
            upload_id=upload_id,
            expected_parts=expected_parts,
            part_size=part_size,
            uploaded_parts=uploaded,
            missing_part_numbers=missing,
            next_batch_urls=next_urls,
            ready_to_complete=ready,
        )

    def complete_upload(
        self,
        auth: AuthInfo,
        directory: str,
        filename: str,
        upload_id: str,
        etags: list[str] | None = None,
    ) -> FileInfo:
        abs_p, tracked = self._resolve_upload_path(auth, directory, filename, upload_id)

        # 合并前先查询已传分片：
        # 1) 在覆盖目标前提前拦截超限上传（绝不破坏已有对象）
        # 2) 当调用方省略 etags 时，自动从对象存储收集完整 ETag，大幅降低 Agent 出错率
        try:
            live_parts = sorted(self.os.list_parts(abs_p, upload_id), key=lambda p: p.number)
        except ObjectNotFoundError as exc:
            raise NotFoundError(f"分片上传会话不存在: {upload_id}") from exc

        total_uploaded = sum(p.size for p in live_parts)
        if auth.grant is not None:
            if auth.grant.max_size_mb > 0 and total_uploaded > (auth.grant.max_size_mb << 20):
                try:
                    self.os.abort_mpu(abs_p, upload_id)
                except Exception:
                    pass
                self.store.untrack_upload(upload_id)
                raise QuotaExceededError(
                    f"已传分片总大小 ({human_size(total_uploaded)}) 超出授权上限 ({auth.grant.max_size_mb} MiB)，上传已中止"
                )
            ok, reason = self.store.check_upload_quota(auth.grant.id, total_uploaded)
            if not ok:
                raise QuotaExceededError(reason)

        parts_payload: list[tuple[int, str]]
        if etags:
            if len(etags) > MAX_PARTS:
                raise ValidationError(f"etags 超过上限 {MAX_PARTS} 片")
            parts_payload = []
            for idx, raw in enumerate(etags, start=1):
                cleaned = raw.strip().strip('"').strip()
                if not cleaned:
                    raise ValidationError(f"第 {idx} 片的 etag 为空")
                parts_payload.append((idx, cleaned))
        else:
            if not live_parts:
                raise ValidationError("未检测到已上传的分片，无法合并")
            if tracked is not None and tracked.expected_parts > 0:
                present = {p.number for p in live_parts}
                missing = [n for n in range(1, tracked.expected_parts + 1) if n not in present]
                if missing:
                    sample = ", ".join(str(n) for n in missing[:10])
                    suffix = f" 等共 {len(missing)} 片" if len(missing) > 10 else ""
                    raise ValidationError(f"尚有缺失分片未上传: [{sample}]{suffix}，请先补传后再合并")
            parts_payload = [(p.number, p.etag.strip().strip('"')) for p in live_parts]

        try:
            self.os.complete_mpu(abs_p, upload_id, parts_payload)
        except ObjectNotFoundError as exc:
            raise NotFoundError(f"分片上传会话不存在: {upload_id}") from exc

        self.store.untrack_upload(upload_id)
        try:
            fi = self.os.head(abs_p)
        except Exception:
            fi = FileInfo(
                path=abs_p,
                size=total_uploaded,
                etag="",
                content_type=tracked.content_type if tracked else "",
                mtime=self.now(),
                metadata={"sha256": tracked.sha256} if (tracked and tracked.sha256) else {},
            )

        if auth.grant is not None:
            if auth.grant.max_size_mb > 0 and fi.size > (auth.grant.max_size_mb << 20):
                try:
                    self.os.delete(abs_p)
                except Exception:
                    pass
                raise QuotaExceededError(
                    f"合并后文件 ({human_size(fi.size)}) 超出上限 ({auth.grant.max_size_mb} MiB)，已删除"
                )
            self.store.record_upload(auth.grant.id, fi.size)

        self._audit(auth, "complete_upload", abs_p, f"size={fi.size} parts={len(parts_payload)}")
        return FileInfo(
            path=self.rel_path(auth, fi.path),
            size=fi.size,
            etag=fi.etag,
            content_type=fi.content_type,
            mtime=fi.mtime,
            metadata=fi.metadata,
        )

    def abort_upload(
        self,
        auth: AuthInfo,
        directory: str,
        filename: str,
        upload_id: str,
    ) -> None:
        abs_p, _ = self._resolve_upload_path(auth, directory, filename, upload_id)
        try:
            self.os.abort_mpu(abs_p, upload_id)
        except ObjectNotFoundError:
            pass
        self.store.untrack_upload(upload_id)
        self._audit(auth, "abort_upload", abs_p, f"upload_id={upload_id[:16]}")

    def list_pending_uploads(self, auth: AuthInfo, directory: str = "") -> list[PendingUpload]:
        self._require_power(auth)
        d = self.abs_dir_path(auth, directory)
        live = self.os.list_mpus(d)
        tracked = self.store.list_tracked_uploads()
        live_ids = {u.upload_id for u in live}

        # 仅当在根目录全量查询时顺手清理 TOS 中已消失的陈旧追踪记录，消除幽灵条目
        if not d:
            for tid in list(tracked.keys()):
                if tid not in live_ids:
                    self.store.untrack_upload(tid)

        out: list[PendingUpload] = []
        for u in live:
            t = tracked.get(u.upload_id)
            if t is not None:
                out.append(
                    PendingUpload(
                        path=u.path,
                        upload_id=u.upload_id,
                        initiated=u.initiated,
                        tracked=True,
                        grant_id=t.grant_id,
                        expires_at=t.expires_at,
                    )
                )
            else:
                out.append(u)
        out.sort(key=lambda item: (item.path, item.upload_id))
        return out

    # ---------- 文件管理（PowerUser 与 Space 读写码用户，严格受限于各自作用域） ----------

    def delete_file(self, auth: AuthInfo, path: str) -> None:
        self._require_manage(auth)
        abs_p = self.abs_file_path(auth, path)
        if not self.os.exists(abs_p):
            raise NotFoundError(f"文件不存在: {path}")
        self.os.delete(abs_p)
        self.store.clear_expiry(abs_p)
        self._audit(auth, "delete_file", abs_p)

    def delete_tree(
        self,
        auth: AuthInfo,
        directory: str,
        *,
        max_items: int = 1000,
        confirm: bool = False,
    ) -> int:
        self._require_manage(auth)
        if not confirm:
            raise ValidationError("删除目录不可逆：确认后请带 confirm=true 重新调用")
        if max_items <= 0 or max_items > 10_000:
            max_items = 1000
        try:
            rel_clean = clean_dir_path(directory)
        except BadPathError as exc:
            raise ValidationError(f"目录路径无效: {exc}") from exc
        if not rel_clean:
            raise ValidationError("拒绝删除整个根目录；请指定具体子目录")
        d = self.abs_dir_path(auth, rel_clean)
        if auth.scope and not key_within(auth.scope, d):
            raise PermissionDeniedError("路径超出授权目录范围")
        deleted = self.os.delete_prefix(d, max_items)
        self.store.clear_expiry_prefix(d)
        self._audit(auth, "delete_tree", d, f"deleted={deleted}")
        return deleted

    def batch_delete(
        self,
        auth: AuthInfo,
        *,
        files: list[str] | None = None,
        dirs: list[str] | None = None,
    ) -> dict[str, int]:
        self._require_manage(auth)
        file_list = files or []
        dir_list = dirs or []
        if not file_list and not dir_list:
            raise ValidationError("请至少指定一个要删除的文件或目录")
        if len(file_list) + len(dir_list) > 200:
            raise ValidationError("单次批量删除上限为 200 项")

        deleted_files = 0
        deleted_objects = 0
        for f in file_list:
            abs_p = self.abs_file_path(auth, f)
            if self.os.exists(abs_p):
                self.os.delete(abs_p)
                self.store.clear_expiry(abs_p)
                deleted_files += 1
        for d in dir_list:
            deleted_objects += self.delete_tree(auth, d, max_items=2000, confirm=True)

        self._audit(
            auth,
            "batch_delete",
            auth.scope or "/",
            f"files={deleted_files} dir_objects={deleted_objects}",
        )
        return {"deleted_files": deleted_files, "deleted_dir_objects": deleted_objects}

    def copy_file(
        self,
        auth: AuthInfo,
        src: str,
        dst: str,
        *,
        allow_overwrite: bool = False,
    ) -> None:
        self._require_manage(auth)
        src_abs = self.abs_file_path(auth, src)
        dst_abs = self.abs_file_path(auth, dst)
        if src_abs == dst_abs:
            raise ValidationError("src 与 dst 相同")
        if not self.os.exists(src_abs):
            raise NotFoundError(f"源文件不存在: {src}")
        if not allow_overwrite and self.os.exists(dst_abs):
            raise ConflictError(f"目标已存在: {dst} (如需覆盖请传 allow_overwrite=true)")
        self.os.copy(src_abs, dst_abs)
        self._audit(auth, "copy_file", dst_abs, f"src={src_abs}")

    def move_file(
        self,
        auth: AuthInfo,
        src: str,
        dst: str,
        *,
        allow_overwrite: bool = False,
    ) -> None:
        self._require_manage(auth)
        src_abs = self.abs_file_path(auth, src)
        dst_abs = self.abs_file_path(auth, dst)
        if src_abs == dst_abs:
            raise ValidationError("src 与 dst 相同")
        if not self.os.exists(src_abs):
            raise NotFoundError(f"源文件不存在: {src}")
        if not allow_overwrite and self.os.exists(dst_abs):
            raise ConflictError(f"目标已存在: {dst} (如需覆盖请传 allow_overwrite=true)")
        self.os.copy(src_abs, dst_abs)
        self.os.delete(src_abs)
        self.store.move_expiry(src_abs, dst_abs)
        rebased = self.store.rebase_grants(src_abs, dst_abs, is_dir=False)
        self._audit(auth, "move_file", dst_abs, f"src={src_abs} grants_rebased={rebased}")

    def move_directory(
        self,
        auth: AuthInfo,
        src_dir: str,
        dst_dir: str,
        *,
        allow_overwrite: bool = False,
    ) -> int:
        """移动或重命名整个目录（服务端递归复制全部子对象、迁移有效期计划并删除源前缀）。"""
        self._require_manage(auth)
        try:
            src_rel = clean_dir_path(src_dir)
            dst_rel = clean_dir_path(dst_dir)
        except BadPathError as exc:
            raise ValidationError(f"目录路径无效: {exc}") from exc
        if not src_rel or not dst_rel:
            raise ValidationError("目录路径不能为空（不支持移动根目录）")

        src_abs = self.abs_dir_path(auth, src_rel)
        dst_abs = self.abs_dir_path(auth, dst_rel)
        if auth.scope and (not key_within(auth.scope, src_abs) or not key_within(auth.scope, dst_abs)):
            raise PermissionDeniedError("路径超出授权目录范围")
        if src_abs == dst_abs:
            raise ValidationError("源目录与目标目录相同")
        if dst_abs.startswith(src_abs + "/"):
            raise ValidationError("不能将目录移动到其自身子目录内")

        if not allow_overwrite:
            dst_entries, _ = self.os.list(dst_abs, recursive=True, max_keys=1)
            if dst_entries or self.os.exists(dst_abs + "/") or self.os.exists(dst_abs):
                raise ConflictError(f"目标目录已存在: {dst_dir}")

        # 逐层非递归遍历：同时收集文件与子目录（含仅有 0 字节占位对象的空目录）
        files: list[str] = []
        subdirs: list[str] = []
        stack = [src_abs]
        while stack:
            cur = stack.pop()
            cont = ""
            while True:
                page, cont = self.os.list(cur, recursive=False, max_keys=1000, cont_token=cont)
                for e in page:
                    if e.is_dir:
                        subdirs.append(e.path)
                        stack.append(e.path)
                    else:
                        files.append(e.path)
                if len(files) + len(subdirs) > 2000:
                    raise QuotaExceededError("目录内对象超过 2000 个，请分批迁移")
                if not cont:
                    break

        has_placeholder = self.os.exists(src_abs + "/")
        if not files and not subdirs and not has_placeholder:
            raise NotFoundError(f"源目录不存在: {src_dir}")

        prefix_len = len(src_abs)
        copied: list[tuple[str, str]] = []
        try:
            for old_p in files:
                new_p = dst_abs + old_p[prefix_len:]
                self.os.copy(old_p, new_p)
                copied.append((old_p, new_p))
            # 重建所有（含嵌套）空目录占位
            for d in subdirs:
                if self.os.exists(d + "/"):
                    self.os.put_bytes(dst_abs + d[prefix_len:] + "/", b"", content_type="application/x-directory")
            if has_placeholder or not files:
                self.os.put_bytes(dst_abs + "/", b"", content_type="application/x-directory")
        except Exception as exc:
            raise ConflictError(
                f"目录迁移中断：已复制 {len(copied)}/{len(files)} 个文件到目标，源目录保持原样未删除，可修正后重试（允许覆盖）: {exc}"
            ) from exc

        # 全部复制成功后才迁移有效期与授权路径，再删除源前缀
        for old_p, new_p in copied:
            self.store.move_expiry(old_p, new_p)
        rebased = self.store.rebase_grants(src_abs, dst_abs, is_dir=True)
        while True:
            if self.os.delete_prefix(src_abs, max_items=1000) < 1000:
                break
        self.store.clear_expiry_prefix(src_abs)
        moved = len(files) if files else 1
        self._audit(
            auth, "move_directory", dst_abs, f"src={src_abs} moved={moved} grants_rebased={rebased}"
        )
        return moved

    # ---------- 文件与目录有效期治理（PowerUser 专属） ----------

    def list_object_expiries(
        self,
        auth: AuthInfo,
        *,
        directory: str = "",
        limit: int = 500,
    ) -> list[ExpiringObject]:
        self._require_power(auth)
        d = self.abs_dir_path(auth, directory) if directory.strip() else ""
        return self.store.list_expiring_objects(prefix=d, limit=limit)

    def set_object_expiry(
        self,
        auth: AuthInfo,
        *,
        files: list[str] | None = None,
        dirs: list[str] | None = None,
        expires_at: datetime | None = None,
        ttl_minutes: int = 0,
        clear: bool = False,
        allow_root: bool = False,
    ) -> dict[str, Any]:
        """批量为指定文件或目录内全部文件设置、延长或清除自动过期时间。"""
        self._require_power(auth)
        file_list = [f for f in (files or []) if str(f).strip()]
        dir_list = [d for d in (dirs or []) if d is not None]
        if not file_list and not dir_list:
            raise ValidationError("请至少指定一个文件或目录")
        if len(file_list) + len(dir_list) > 200:
            raise ValidationError("单次批量设置有效期上限为 200 项")

        now = self.now()
        target_exp: datetime | None = None
        if not clear:
            if expires_at is not None:
                target_exp = expires_at
            elif ttl_minutes > 0:
                target_exp = now + timedelta(minutes=ttl_minutes)
            else:
                raise ValidationError("请提供有效的 expires_at、ttl_minutes (>0) 或传 clear=true 设为永久有效")
            if target_exp <= now:
                raise ValidationError("到期时间必须晚于当前时间")
            if target_exp > now + timedelta(days=MAX_OBJECT_EXPIRY_DAYS):
                raise ValidationError(f"到期时间最长不超过 {MAX_OBJECT_EXPIRY_DAYS} 天")

        clean_files: list[str] = []
        for f in file_list:
            abs_p = self.abs_file_path(auth, f)
            if not clear and not self.os.exists(abs_p):
                raise NotFoundError(f"文件不存在: {f}")
            clean_files.append(abs_p)

        clean_dirs: list[str] = []
        for raw_d in dir_list:
            d_abs = self.abs_dir_path(auth, raw_d)
            if not d_abs and not allow_root:
                raise ValidationError("对整个根目录批量设置有效期需显式传 allow_root=true")
            clean_dirs.append(d_abs)

        affected = 0
        if clear:
            for abs_p in clean_files:
                self.store.clear_expiry(abs_p)
                affected += 1
            for d_abs in clean_dirs:
                affected += self.store.clear_expiry_prefix(d_abs)
            self._audit(
                auth,
                "clear_object_expiry",
                clean_files[0] if len(clean_files) == 1 and not clean_dirs else (clean_dirs[0] if len(clean_dirs) == 1 and not clean_files else "/"),
                f"affected={affected}",
            )
            return {"ok": True, "cleared": True, "affected": affected, "expires_at": None}

        assert target_exp is not None
        seen: set[str] = set()
        for abs_p in clean_files:
            if abs_p not in seen:
                self.store.schedule_expiry(abs_p, target_exp)
                seen.add(abs_p)
                affected += 1

        for d_abs in clean_dirs:
            cont = ""
            dir_files: list[str] = []
            while True:
                page, cont = self.os.list(d_abs, recursive=True, max_keys=1000, cont_token=cont)
                for e in page:
                    if not e.is_dir:
                        dir_files.append(e.path)
                if len(dir_files) > 5000:
                    raise QuotaExceededError("单次目录递归设置有效期上限为 5000 个文件")
                if not cont:
                    break
            for p in dir_files:
                if p not in seen:
                    self.store.schedule_expiry(p, target_exp)
                    seen.add(p)
                    affected += 1

        target_label = (
            clean_files[0]
            if len(clean_files) == 1 and not clean_dirs
            else (clean_dirs[0] or "/" if len(clean_dirs) == 1 and not clean_files else "/")
        )
        self._audit(
            auth,
            "set_object_expiry",
            target_label,
            f"affected={affected} expires_at={target_exp.isoformat()}",
        )
        return {
            "ok": True,
            "cleared": False,
            "affected": affected,
            "expires_at": target_exp.isoformat(),
        }

    def get_download_url(
        self,
        auth: AuthInfo,
        path: str,
        *,
        expires_minutes: int = 360,
        as_attachment: bool = False,
        filename: str = "",
    ) -> tuple[str, datetime]:
        self._require_manage(auth)
        if expires_minutes <= 0:
            expires_minutes = 360
        if expires_minutes > MAX_PRESIGN_MINUTES:
            raise ValidationError(f"expires_minutes 最长 {MAX_PRESIGN_MINUTES} (7 天)")
        abs_p = self.abs_file_path(auth, path)
        if not self.os.exists(abs_p):
            raise NotFoundError(f"文件不存在: {path}")
        dl_name = filename.strip() or base_name(abs_p)
        disp = "attachment" if as_attachment else "inline"
        ttl = expires_minutes * 60
        url = self.os.presign_get(abs_p, ttl, content_disposition=content_disposition(dl_name, disp))
        expires_at = self.now() + timedelta(seconds=ttl)
        self._audit(auth, "get_download_url", abs_p, f"ttl_min={expires_minutes}")
        return url, expires_at

    def batch_download_urls(
        self,
        auth: AuthInfo,
        paths: list[str],
        *,
        expires_minutes: int = 360,
        as_attachment: bool = True,
    ) -> list[dict[str, Any]]:
        self._require_power(auth)
        if not paths or len(paths) > 100:
            raise ValidationError("paths 数量须为 1~100")
        results: list[dict[str, Any]] = []
        for p in paths:
            try:
                url, exp = self.get_download_url(
                    auth, p, expires_minutes=expires_minutes, as_attachment=as_attachment
                )
                results.append({"path": p, "url": url, "expires_at": exp.isoformat(), "ok": True})
            except ServiceError as exc:
                results.append({"path": p, "error": str(exc), "ok": False})
        return results

    # ---------- 授权管理（PowerUser 专属） ----------

    def _validate_grant_ttl(self, ttl_minutes: int, *, allow_long_ttl: bool = False) -> timedelta:
        mins = ttl_minutes if ttl_minutes > 0 else 1440
        cap = MAX_ADMIN_GRANT_MINUTES if allow_long_ttl else MAX_GRANT_MINUTES
        if mins > cap:
            days = cap // 1440
            raise ValidationError(f"ttl_minutes 最长 {cap} ({days} 天)")
        return timedelta(minutes=mins)

    def create_upload_key(
        self,
        auth: AuthInfo,
        directory: str = "",
        *,
        ttl_minutes: int = 1440,
        max_size_mb: int = 0,
        max_total_mb: int = 0,
        max_files: int = 0,
        note: str = "",
        allow_root: bool = False,
        allow_long_ttl: bool = False,
    ) -> tuple[str, Grant]:
        self._require_power(auth)
        d = self.abs_dir_path(auth, directory)
        if not d and not allow_root:
            raise ValidationError("未指定 directory（授权整个根目录风险极高）；如确需授权根目录请传 allow_root=true")
        if max_size_mb < 0 or max_total_mb < 0 or max_files < 0:
            raise ValidationError("大小与文件数上限不能为负")
        ttl = self._validate_grant_ttl(ttl_minutes, allow_long_ttl=allow_long_ttl)
        token, grant = self.store.create_grant(
            kind=KIND_UPLOAD,
            directory=d,
            ttl=ttl,
            note=note.strip(),
            max_size_mb=max_size_mb,
            max_total_mb=max_total_mb,
            max_files=max_files,
        )
        self._audit(auth, "create_upload_key", d or "/", f"id={grant.id} max_mb={max_size_mb}")
        return token, grant

    def create_share_link(
        self,
        auth: AuthInfo,
        *,
        directory: str = "",
        file_path: str = "",
        ttl_minutes: int = 1440,
        note: str = "",
        passcode: str = "",
        max_downloads: int = 0,
        allow_root: bool = False,
        allow_long_ttl: bool = False,
    ) -> tuple[str, str, Grant]:
        """创建分享链接（支持目录浏览页 `/s/<token>` 或单文件可吊销分享 `/s/<token>` + 短链 `/d/<token>`）。"""
        self._require_power(auth)
        if max_downloads < 0:
            raise ValidationError("max_downloads 不能为负")
        if passcode and (len(passcode) < 4 or len(passcode) > 64):
            raise ValidationError("passcode 长度须在 4~64 字符之间")
        if directory and file_path:
            raise ValidationError("directory 与 file_path 请二选一")

        target_file = ""
        if file_path.strip():
            abs_file = self.abs_file_path(auth, file_path)
            if not self.os.exists(abs_file):
                raise NotFoundError(f"文件不存在: {file_path}")
            target_file = abs_file
            d = dir_name(abs_file)
        else:
            d = self.abs_dir_path(auth, directory)
            if not d and not allow_root:
                raise ValidationError("未指定 directory（分享整个根目录风险极高）；如确需分享根目录请传 allow_root=true")

        ttl = self._validate_grant_ttl(ttl_minutes, allow_long_ttl=allow_long_ttl)
        token, grant = self.store.create_grant(
            kind=KIND_SHARE,
            directory=d,
            target_file=target_file,
            ttl=ttl,
            note=note.strip(),
            passcode=passcode,
            max_downloads=max_downloads,
        )
        share_url = f"{self.cfg.public_url}/s/{token}"
        direct_url = f"{self.cfg.public_url}/d/{token}" if target_file else ""
        self._audit(
            auth,
            "create_share_link",
            target_file or d or "/",
            f"id={grant.id} single={bool(target_file)} passcode={bool(passcode)} max_dl={max_downloads}",
        )
        return share_url, direct_url, grant

    def create_drop_link(
        self,
        auth: AuthInfo,
        directory: str = "",
        *,
        ttl_minutes: int = 1440,
        max_size_mb: int = 0,
        max_total_mb: int = 0,
        max_files: int = 0,
        passcode: str = "",
        blind: bool = True,
        note: str = "",
        allow_root: bool = False,
        allow_long_ttl: bool = False,
    ) -> tuple[str, Grant]:
        """创建 Web 拖拽上传投放页链接（`/u/<token>`），对方无需 MCP 客户端即可用浏览器上传。"""
        self._require_power(auth)
        d = self.abs_dir_path(auth, directory)
        if not d and not allow_root:
            raise ValidationError("未指定 directory；如确需允许投递到根目录请传 allow_root=true")
        if max_size_mb < 0 or max_total_mb < 0 or max_files < 0:
            raise ValidationError("大小与文件数上限不能为负")
        if passcode and (len(passcode) < 4 or len(passcode) > 64):
            raise ValidationError("passcode 长度须在 4~64 字符之间")
        ttl = self._validate_grant_ttl(ttl_minutes, allow_long_ttl=allow_long_ttl)
        token, grant = self.store.create_grant(
            kind=KIND_DROP,
            directory=d,
            ttl=ttl,
            note=note.strip(),
            passcode=passcode,
            max_size_mb=max_size_mb,
            max_total_mb=max_total_mb,
            max_files=max_files,
            blind=blind,
        )
        drop_url = f"{self.cfg.public_url}/u/{token}"
        self._audit(auth, "create_drop_link", d or "/", f"id={grant.id} blind={blind} max_mb={max_size_mb}")
        return drop_url, grant

    def create_share_key(
        self,
        auth: AuthInfo,
        directory: str = "",
        *,
        ttl_minutes: int = 1440,
        custom_key: str = "",
        max_size_mb: int = 0,
        max_total_mb: int = 0,
        max_files: int = 0,
        note: str = "",
        allow_root: bool = False,
        allow_long_ttl: bool = False,
    ) -> tuple[str, str, str, Grant]:
        """创建 Send Anywhere 风格的易输入短 share_key（默认 6 位数字），持有者可在 Web GUI 上任意读写指定目录及其子目录。"""
        self._require_power(auth)
        d = self.abs_dir_path(auth, directory)
        if not d and not allow_root:
            raise ValidationError("未指定 directory（授权整个根目录读写风险极高）；如确需授权根目录请传 allow_root=true")
        if max_size_mb < 0 or max_total_mb < 0 or max_files < 0:
            raise ValidationError("大小与文件数上限不能为负")
        ttl = self._validate_grant_ttl(ttl_minutes, allow_long_ttl=allow_long_ttl)
        try:
            plain_key, grant = self.store.create_space_key(
                directory=d,
                ttl=ttl,
                custom_key=custom_key,
                note=note.strip(),
                max_size_mb=max_size_mb,
                max_total_mb=max_total_mb,
                max_files=max_files,
            )
        except ValueError as exc:
            raise ValidationError(str(exc)) from exc

        web_url = f"{self.cfg.public_url}/"
        quick_url = f"{self.cfg.public_url}/k/{plain_key}"
        self._audit(
            auth,
            "create_share_key",
            d or "/",
            f"id={grant.id} hint={grant.key_hint} max_mb={max_size_mb}",
        )
        return plain_key, web_url, quick_url, grant

    def list_grants(self, auth: AuthInfo) -> list[GrantInfo]:
        self._require_power(auth)
        return [to_grant_info(g) for g in self.store.list_grants()]

    def list_all_grants(
        self,
        auth: AuthInfo,
        *,
        kind: str = "",
        status: str = "all",
    ) -> list[Grant]:
        self._require_power(auth)
        if kind and kind not in (KIND_UPLOAD, KIND_SHARE, KIND_DROP, KIND_SPACE):
            raise ValidationError(f"不支持的授权类型: {kind}")
        if status not in ("all", "active", "expired", "revoked"):
            raise ValidationError(f"不支持的状态过滤: {status}")
        return self.store.list_all_grants(kind=kind, status=status)

    def update_grant(
        self,
        auth: AuthInfo,
        grant_id: str,
        *,
        expires_at: datetime | None = None,
        ttl_minutes: int | None = None,
        note: str | None = None,
        max_size_mb: int | None = None,
        max_total_mb: int | None = None,
        max_files: int | None = None,
        max_downloads: int | None = None,
        passcode: str | None = None,
        blind: bool | None = None,
    ) -> Grant:
        self._require_power(auth)
        gid = grant_id.strip()
        if not gid:
            raise ValidationError("缺少授权 id")

        for field_name, val in (
            ("max_size_mb", max_size_mb),
            ("max_total_mb", max_total_mb),
            ("max_files", max_files),
            ("max_downloads", max_downloads),
        ):
            if val is not None and val < 0:
                raise ValidationError(f"{field_name} 不能为负")

        if passcode is not None and passcode != "" and (len(passcode) < 4 or len(passcode) > 64):
            raise ValidationError("passcode 长度须在 4~64 字符之间（传空字符串可取消提取码）")

        now = self.now()
        target_exp = expires_at
        if target_exp is None and ttl_minutes is not None:
            if ttl_minutes <= 0:
                raise ValidationError("ttl_minutes 必须大于 0")
            if ttl_minutes > MAX_ADMIN_GRANT_MINUTES:
                raise ValidationError(f"ttl_minutes 最长 {MAX_ADMIN_GRANT_MINUTES} (365 天)")
            target_exp = now + timedelta(minutes=ttl_minutes)
        elif target_exp is not None:
            if target_exp <= now:
                raise ValidationError("新的到期时间必须晚于当前时间（如需立即失效请使用吊销）")
            if target_exp > now + timedelta(minutes=MAX_ADMIN_GRANT_MINUTES):
                raise ValidationError("新的到期时间最长不超过当前起 365 天")

        try:
            updated = self.store.update_grant(
                gid,
                expires_at=target_exp,
                note=note.strip() if note is not None else None,
                max_size_mb=max_size_mb,
                max_total_mb=max_total_mb,
                max_files=max_files,
                max_downloads=max_downloads,
                passcode=passcode,
                blind=blind,
            )
        except ValueError as exc:
            raise ConflictError(str(exc)) from exc

        if updated is None:
            raise NotFoundError(f"未找到 id 为 {gid!r} 的授权")

        self._audit(
            auth,
            "update_grant",
            updated.target_file or updated.directory or "/",
            f"id={gid} kind={updated.kind} exp={updated.expires_at.isoformat()}",
        )
        return updated

    def delete_grant(self, auth: AuthInfo, grant_id: str) -> GrantKind:
        self._require_power(auth)
        gid = grant_id.strip()
        kind = self.store.delete_grant(gid)
        if kind is None:
            raise NotFoundError(f"未找到 id 为 {gid!r} 的授权记录")
        self._audit(auth, "delete_grant", "", f"id={gid} kind={kind}")
        return kind

    def revoke_grant(self, auth: AuthInfo, grant_id: str) -> GrantKind:
        self._require_power(auth)
        kind = self.store.revoke_grant(grant_id.strip())
        if kind is None:
            raise NotFoundError(f"未找到 id 为 {grant_id!r} 的有效授权")
        self._audit(auth, "revoke_grant", "", f"id={grant_id} kind={kind}")
        return kind

    def storage_usage(self, auth: AuthInfo) -> tuple[int, int, bool]:
        self._require_power(auth)
        return self.os.usage(200_000)

    def query_audit_logs(self, auth: AuthInfo, *, limit: int = 50, action: str = "") -> list[AuditRecord]:
        self._require_power(auth)
        return self.store.query_audit_logs(limit=limit, action=action.strip())

    # ---------- 后台维护任务（Janitor） ----------

    def run_janitor_once(self) -> dict[str, int]:
        stats = {"purged_grants": 0, "purged_audits": 0, "expired_files_deleted": 0, "aborted_mpus": 0}
        c_g, c_a = self.store.purge_expired_records()
        stats["purged_grants"] = c_g
        stats["purged_audits"] = c_a

        for item in self.store.list_due_expiring_objects():
            try:
                self.os.delete(item.object_path)
                self.store.clear_expiry(item.object_path)
                stats["expired_files_deleted"] += 1
            except ObjectNotFoundError:
                self.store.clear_expiry(item.object_path)
            except Exception:
                continue

        if self.cfg.auto_abort_orphan_uploads:
            for up in self.store.list_expired_uploads():
                try:
                    self.os.abort_mpu(up.rel_path, up.upload_id)
                except ObjectNotFoundError:
                    pass
                except Exception:
                    continue
                self.store.untrack_upload(up.upload_id)
                stats["aborted_mpus"] += 1

        return stats
