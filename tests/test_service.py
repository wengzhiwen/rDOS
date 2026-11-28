from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from rdos.auth import ROLE_POWER, ROLE_UPLOADER, AuthInfo
from rdos.config import Config
from rdos.service import (
    ConflictError,
    NotFoundError,
    PermissionDeniedError,
    PlanUploadArgs,
    QuotaExceededError,
    Service,
    ValidationError,
    plan_multipart,
)
from rdos.store import KIND_UPLOAD, Store
from tests.fakestore import FakeObjectStore


def _make_service(tmp_path: Path, *, auto_abort: bool = False) -> tuple[Service, Store, FakeObjectStore, list[datetime]]:
    now = [datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)]
    cfg = Config(
        api_key="master-key-0123456789abcdef",
        addr=":8080",
        host="127.0.0.1",
        port=8080,
        public_url="https://files.example.com",
        db_path=str(tmp_path / "test.db"),
        endpoint="https://tos-s3-cn-beijing.volces.com",
        public_endpoint="",
        region="cn-beijing",
        access_key="ak",
        secret_key="sk",
        bucket="rdos-test",
        root_prefix="",
        auto_abort_orphan_uploads=auto_abort,
    )
    store = Store(cfg.db_path, now_fn=lambda: now[0])
    fake = FakeObjectStore()
    svc = Service(cfg, store, fake, now_fn=lambda: now[0])
    return svc, store, fake, now


def _power() -> AuthInfo:
    return AuthInfo(role=ROLE_POWER, key_id="power")


def test_plan_multipart_boundaries() -> None:
    ps, n = plan_multipart(10 << 30, 0)
    assert ps == (64 << 20) and n == 160

    ps, n = plan_multipart(40 << 40, 0)
    assert 9990 <= n <= 10_000 and (4 << 30) <= ps <= (5 << 30)

    with pytest.raises(ValidationError):
        plan_multipart(100 << 40, 0)
    with pytest.raises(ValidationError):
        plan_multipart(1 << 30, 1)


def test_plan_upload_zero_size_and_content_type_and_lazy_presign(tmp_path: Path) -> None:
    svc, store, fake, _ = _make_service(tmp_path)
    try:
        # P0 修复：省略 size_bytes (0) 应正常走 direct 单链接直传，而非报错！
        plan = svc.plan_upload(
            _power(),
            PlanUploadArgs(directory="dataset/", filename="empty.txt", size_bytes=0, content_type="text/plain"),
        )
        assert plan.mode == "direct"
        assert plan.path == "dataset/empty.txt"
        # P0 修复：带 content_type 时 curl 命令必须包含对应 -H，避免 403
        assert "Content-Type: text/plain" in plan.instructions
        assert plan.required_headers["Content-Type"] == "text/plain"

        # P1 修复：>200 片时不空签上千个 URL
        big_plan = svc.plan_upload(
            _power(),
            PlanUploadArgs(directory="big", filename="huge.tar", size_bytes=30 << 30),  # 480 片
        )
        assert big_plan.mode == "multipart"
        assert big_plan.part_count == 480
        assert big_plan.part_urls == []
        assert len(fake.part_presigns) == 0  # 零浪费签名！
        # 指令使用跨平台免落盘方案，不再含 macOS 报错的 split -d
        assert "split -b" not in big_plan.instructions
    finally:
        store.close()


def test_strict_scope_isolation_no_sibling_escape_and_nested_same_name_works(tmp_path: Path) -> None:
    svc, store, fake, _ = _make_service(tmp_path)
    try:
        # 同时存在同名外部文件 "proj" 与内部同名子目录 "proj/proj/inner.txt"
        fake.seed("proj", b"SECRET-OUTSIDE-DIR")
        fake.seed("proj/x.txt", b"ok")
        fake.seed("proj/proj/inner.txt", b"nested-ok")
        fake.seed("other/secret.txt", b"nope")

        _, g = store.create_grant(kind=KIND_UPLOAD, directory="proj", ttl=timedelta(hours=1))
        up = AuthInfo(role=ROLE_UPLOADER, scope=g.directory, key_id=g.id, grant=g)

        # 1) 根目录列表仅含 proj/ 内对象
        res = svc.list_files(up, "")
        names = sorted(e.name for e in res.entries)
        assert names == ["proj", "x.txt"]

        # 2) 同名子目录 proj/proj/ 可正常访问（修复旧版死循环与 404！）
        nested_list = svc.list_files(up, "proj")
        assert len(nested_list.entries) == 1 and nested_list.entries[0].path == "proj/inner.txt"
        fi = svc.stat_file(up, "proj/inner.txt")
        assert fi.path == "proj/inner.txt" and fi.size == len(b"nested-ok")

        # 3) 绝不可能访问到外部同名文件 "proj" 或穿越到 other/
        with pytest.raises(NotFoundError):
            svc.stat_file(up, "proj")  # 被严格解析为 proj/proj，而非外部文件 proj
        for bad in ["../other/secret.txt", "..", "/other/secret.txt", ""]:
            with pytest.raises(ValidationError):
                svc.stat_file(up, bad)

        # 4) Defense-in-depth：Uploader 不能调用任意 Power 操作
        with pytest.raises(PermissionDeniedError):
            svc.delete_file(up, "x.txt")
        with pytest.raises(PermissionDeniedError):
            svc.copy_file(up, "x.txt", "y.txt")
        with pytest.raises(PermissionDeniedError):
            svc.move_file(up, "x.txt", "y.txt")
        with pytest.raises(PermissionDeniedError):
            svc.get_download_url(up, "x.txt")
    finally:
        store.close()


def test_upload_key_size_enforcement_and_complete_auto_etag_and_no_clobber(tmp_path: Path) -> None:
    svc, store, fake, _ = _make_service(tmp_path)
    try:
        _, g = store.create_grant(
            kind=KIND_UPLOAD, directory="proj", ttl=timedelta(hours=1), max_size_mb=10
        )
        up = AuthInfo(role=ROLE_UPLOADER, scope=g.directory, key_id=g.id, grant=g)

        # 有 max_size_mb 时必须传 size_bytes，且直传会签入 ContentLength
        with pytest.raises(ValidationError):
            svc.plan_upload(up, PlanUploadArgs(filename="a.bin", size_bytes=0))

        plan = svc.plan_upload(up, PlanUploadArgs(filename="a.bin", size_bytes=1024))
        assert fake.put_presigns[-1]["content_length"] == 1024

        # 预置一个合法已有文件；测试超限分片合并前即被拦截，不覆盖原文件！
        fake.seed("proj/existing.bin", b"precious")
        mp = svc.plan_upload(
            up,
            PlanUploadArgs(
                filename="existing.bin",
                size_bytes=8 << 20,
                part_size_mb=5,
                allow_overwrite=True,
            ),
        )
        assert mp.mode == "multipart" and mp.part_count == 2
        # 恶意上传者实际传了两片各 8MiB = 16MiB > 10MiB 上限
        fake.seed_part(mp.upload_id, 1, 8 << 20, '"e1"')
        fake.seed_part(mp.upload_id, 2, 8 << 20, '"e2"')

        with pytest.raises(QuotaExceededError):
            svc.complete_upload(up, "", "existing.bin", mp.upload_id)

        # 原文件完好无损！
        assert fake.objects["proj/existing.bin"].data == b"precious"

        # 正常免 ETag 自动合并 + 断点续传 + 返回相对路径
        mp2 = svc.plan_upload(up, PlanUploadArgs(filename="good.bin", size_bytes=8 << 20, part_size_mb=5))
        fake.seed_part(mp2.upload_id, 1, 5 << 20, '"e1"')
        rp = svc.resume_upload(up, "", "good.bin", mp2.upload_id)
        assert rp.missing_part_numbers == [2] and not rp.ready_to_complete
        assert len(rp.next_batch_urls) == 1 and rp.next_batch_urls[0].part == 2

        # 缺片时免 ETag 合并应报错提示缺哪片
        with pytest.raises(ValidationError, match="缺失分片"):
            svc.complete_upload(up, "", "good.bin", mp2.upload_id)

        # 补齐第 2 片后免 ETag 自动合并成功，且返回路径为相对路径 good.bin（不泄露 proj/）
        fake.seed_part(mp2.upload_id, 2, 3 << 20, '"e2"')
        fi = svc.complete_upload(up, "", "good.bin", mp2.upload_id)
        assert fi.path == "good.bin" and fi.size == (8 << 20)
    finally:
        store.close()


def test_text_file_inline_and_grants_and_janitor(tmp_path: Path) -> None:
    svc, store, fake, now = _make_service(tmp_path, auto_abort=True)
    try:
        # 内联小文本写入 & 读取（含自动 SHA-256 与 0 字节文件）
        fi = svc.write_text_file(_power(), "cfg", "app.json", '{"ok": true}', retain_days=1)
        assert fi.path == "cfg/app.json" and len(fi.sha256) == 64
        txt, fi2 = svc.read_text_file(_power(), "cfg/app.json")
        assert txt == '{"ok": true}' and fi2.sha256 == fi.sha256

        # 空内容也支持
        fi_empty = svc.write_text_file(_power(), "cfg", "empty.txt", "")
        assert fi_empty.size == 0

        # 防误覆盖
        with pytest.raises(ConflictError):
            svc.copy_file(_power(), "cfg/app.json", "cfg/empty.txt", allow_overwrite=False)
        svc.copy_file(_power(), "cfg/app.json", "cfg/empty.txt", allow_overwrite=True)

        # 防误分享整桶
        with pytest.raises(ValidationError, match="allow_root"):
            svc.create_share_link(_power(), directory="")
        url, _, g = svc.create_share_link(_power(), directory="", allow_root=True)
        assert url.startswith("https://files.example.com/s/share_")
        assert g.directory == ""

        # 单文件分享同时返回短链 /d/
        s_url, d_url, _ = svc.create_share_link(_power(), file_path="cfg/app.json", passcode="1234")
        assert "/s/share_" in s_url and "/d/share_" in d_url

        # 发起分片后推进时间超过 2 天，验证 Janitor 自动清理过期文件 + 孤儿分片
        mp = svc.plan_upload(_power(), PlanUploadArgs(directory="tmp", filename="orphan.bin", size_bytes=10 << 20, part_size_mb=5, expires_minutes=60))
        assert mp.upload_id in fake.mpus
        now[0] = now[0] + timedelta(days=2)
        stats = svc.run_janitor_once()
        assert stats["expired_files_deleted"] == 1
        assert stats["aborted_mpus"] == 1
        assert not fake.exists("cfg/app.json")
        assert mp.upload_id not in fake.mpus
    finally:
        store.close()
