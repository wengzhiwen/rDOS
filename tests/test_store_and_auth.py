from __future__ import annotations

import os
import stat
from datetime import datetime, timedelta, timezone
from pathlib import Path

from rdos.auth import (
    ROLE_POWER,
    ROLE_UPLOADER,
    SlidingWindowRateLimiter,
    authenticate_mcp_token,
    extract_bearer,
    redact_path,
)
from rdos.store import (
    KIND_DROP,
    KIND_SHARE,
    KIND_UPLOAD,
    Store,
    TrackedUpload,
    hash_secret,
    verify_passcode,
)


def test_sqlite_store_roundtrip_and_persistence(tmp_path: Path) -> None:
    db = tmp_path / "rdos.db"
    now = [datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)]
    s1 = Store(str(db), now_fn=lambda: now[0])

    # 验证文件权限为 0600
    mode = stat.S_IMODE(os.stat(db).st_mode)
    assert mode == 0o600

    utok, ug = s1.create_grant(
        kind=KIND_UPLOAD,
        directory="projA",
        ttl=timedelta(hours=1),
        note="partner",
        max_size_mb=100,
        max_total_mb=500,
        max_files=5,
    )
    stok, sg = s1.create_grant(
        kind=KIND_SHARE,
        directory="projA",
        target_file="projA/report.pdf",
        ttl=timedelta(hours=1),
        passcode="sec123",
        max_downloads=2,
    )
    dtok, dg = s1.create_grant(
        kind=KIND_DROP,
        directory="inbox",
        ttl=timedelta(hours=1),
        blind=True,
    )

    assert s1.lookup(KIND_UPLOAD, utok) is not None
    assert s1.lookup(KIND_SHARE, utok) is None
    assert s1.lookup(KIND_SHARE, stok) is not None
    assert s1.lookup(KIND_DROP, dtok) is not None
    assert verify_passcode("sec123", sg.passcode_hash)
    assert not verify_passcode("wrong", sg.passcode_hash)
    assert dg.blind is True

    # 原子下载限次计数
    assert s1.consume_download(sg.id) is True
    assert s1.consume_download(sg.id) is True
    assert s1.consume_download(sg.id) is False  # 第 3 次被原子拒绝

    # 上传配额检查与扣减
    ok, _ = s1.check_upload_quota(ug.id, 200 << 20)
    assert ok
    s1.record_upload(ug.id, 400 << 20)
    ok, reason = s1.check_upload_quota(ug.id, 200 << 20)
    assert not ok and "总容量上限" in reason

    # Tracked upload & Audit log
    s1.track_upload(
        TrackedUpload(
            upload_id="up1",
            object_key="projA/big.bin",
            rel_path="projA/big.bin",
            grant_id=ug.id,
            expected_parts=4,
            part_size=64 << 20,
            sha256="a" * 64,
            content_type="application/octet-stream",
            created_at=now[0],
            expires_at=now[0] + timedelta(hours=2),
        )
    )
    s1.record_audit(actor_role="power", key_id="power", action="create_share_link", target_path="projA/report.pdf")

    # 吊销持久化：重启后绝不复活！
    assert s1.revoke_grant(ug.id) == KIND_UPLOAD
    assert s1.revoke_grant(ug.id) is None
    s1.close()

    # 重新打开 SQLite 验证全部持久化状态
    s2 = Store(str(db), now_fn=lambda: now[0])
    assert s2.lookup(KIND_UPLOAD, utok) is None  # 吊销已落盘
    assert s2.lookup(KIND_SHARE, stok) is not None
    assert s2.get_tracked_upload("up1") is not None
    assert len(s2.query_audit_logs(limit=10)) == 1

    # 过期自动失效
    now[0] = now[0] + timedelta(hours=2)
    assert s2.lookup(KIND_SHARE, stok) is None
    assert len(s2.list_grants()) == 0
    s2.close()


def test_auth_redaction_and_rate_limiter(tmp_path: Path) -> None:
    store = Store(str(tmp_path / "a.db"))
    utok, ug = store.create_grant(kind=KIND_UPLOAD, directory="proj", ttl=timedelta(hours=1))
    api_hash = hash_secret("master-key-0123456789abcdef")

    assert extract_bearer("Bearer abc ") == "abc"
    assert extract_bearer("Basic abc") == ""

    ai_power = authenticate_mcp_token(api_hash, store, "master-key-0123456789abcdef", client_ip="1.2.3.4")
    assert ai_power is not None and ai_power.role == ROLE_POWER and ai_power.client_ip == "1.2.3.4"

    ai_up = authenticate_mcp_token(api_hash, store, utok)
    assert ai_up is not None and ai_up.role == ROLE_UPLOADER and ai_up.scope == "proj" and ai_up.key_id == ug.id

    assert authenticate_mcp_token(api_hash, store, "wrong") is None

    # 脱敏：无论有无下划线都不泄露明文，同时保留子路由便于排查
    assert redact_path("/s/share_1234abcd_supersecretvalue") == "/s/share_1234abcd_***"
    assert redact_path("/api/share/share_1234abcd_supersecret/download") == "/api/share/share_1234abcd_***/download"
    assert redact_path("/u/drop_deadbeef_secret") == "/u/drop_deadbeef_***"
    assert redact_path("/s/malformedtokenwithoutunderscore") == "/s/***"
    assert redact_path("/mcp") == "/mcp"

    # 限流器
    rl = SlidingWindowRateLimiter(max_per_minute=2, window_seconds=60.0)
    assert rl.allow("ip1", now=100.0)[0] is True
    assert rl.allow("ip1", now=101.0)[0] is True
    ok, retry = rl.allow("ip1", now=102.0)
    assert ok is False and retry >= 1
    assert rl.allow("ip1", now=161.0)[0] is True
    store.close()
