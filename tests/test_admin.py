"""管理端 (/admin 与 /api/admin/*) 鉴权隔离、CSRF 防护、目录/文件、有效期、Upload Key 与 Share Link 全生命周期测试。"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlparse

import httpx
import pytest

from rdos.app import create_app
from rdos.config import Config
from rdos.service import Service
from rdos.store import Store
from tests.fakestore import FakeObjectStore


def _build_admin_test_env(tmp_path: Path):
    now = [datetime(2026, 12, 2, 2, 0, tzinfo=timezone.utc)]
    cfg = Config(
        api_key="master-admin-api-key-0123456789abcdef",
        addr=":8080",
        host="127.0.0.1",
        port=8080,
        public_url="https://files.example.com",
        db_path=str(tmp_path / "admin.db"),
        endpoint="https://tos-s3-cn-beijing.volces.com",
        public_endpoint="",
        region="cn-beijing",
        access_key="ak",
        secret_key="sk",
        bucket="rdos-admin-test",
        root_prefix="",
        rate_limit_rpm=0,
    )
    store = Store(cfg.db_path, now_fn=lambda: now[0])
    fake = FakeObjectStore()
    app = create_app(cfg, store, fake, enable_janitor=False)
    # 让 Service 也跟随可控时钟推进，便于精确验证有效期与恢复逻辑
    svc: Service = app.state.service
    svc.now = lambda: now[0]
    return app, cfg, store, fake, now


@pytest.mark.asyncio
async def test_admin_strict_api_key_only_auth_csrf_and_rate_limit(tmp_path: Path) -> None:
    app, cfg, store, _fake, now = _build_admin_test_env(tmp_path)
    try:
        # 预先创建各类非管理员凭据（Upload Key、Share Key、Share Link、Drop Link）
        utok, _ = store.create_grant(kind="upload", directory="proj", ttl=timedelta(hours=2))
        stok, _ = store.create_grant(kind="share", directory="proj", ttl=timedelta(hours=2))
        dtok, _ = store.create_grant(kind="drop", directory="proj", ttl=timedelta(hours=2))
        skey, _ = store.create_space_key(directory="proj", ttl=timedelta(hours=2))

        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test", follow_redirects=False) as client:
                # 1) 管理端页面正常返回且携带完整安全头
                r_page = await client.get("/admin")
                assert r_page.status_code == 200
                assert "rDOS 管理控制台" in r_page.text
                assert r_page.headers["x-frame-options"] == "DENY"
                assert r_page.headers["cache-control"] == "no-store"
                assert "content-security-policy" in r_page.headers

                # 2) 未登录访问任意管理接口均返回 401
                assert (await client.get("/api/admin/session")).json()["authenticated"] is False
                for ep in ("/api/admin/overview", "/api/admin/files", "/api/admin/grants", "/api/admin/expiries", "/api/admin/audit"):
                    assert (await client.get(ep)).status_code == 401

                # 3) 即使已登录普通快传空间 Cookie，也绝不能访问管理端
                r_sp = await client.post("/api/space/auth", json={"key": skey})
                assert r_sp.status_code == 200
                assert (await client.get("/api/admin/files")).status_code == 401

                # 4) 用 Upload Key / Share Key / Share Link / Drop Link 尝试登录或 Bearer 访问管理端一律 401！
                for non_admin_cred in (utok, skey, stok, dtok, "wrong-api-key-1234567890"):
                    r_bad_login = await client.post("/api/admin/auth", json={"api_key": non_admin_cred})
                    assert r_bad_login.status_code == 401
                    r_bad_bearer = await client.get(
                        "/api/admin/overview",
                        headers={"Authorization": f"Bearer {non_admin_cred}"},
                    )
                    assert r_bad_bearer.status_code == 401

                # 5) 正确主 API Key 登录成功，签发路径限定为 /api/admin 的 HttpOnly Cookie
                r_login = await client.post("/api/admin/auth", json={"api_key": cfg.api_key, "ttl_hours": 2})
                assert r_login.status_code == 200
                assert r_login.json()["authenticated"] is True
                set_cookie = r_login.headers.get("set-cookie", "")
                assert "HttpOnly" in set_cookie
                assert "Path=/api/admin" in set_cookie

                assert (await client.get("/api/admin/overview")).status_code == 200

                # 6) CSRF 防护：跨站 Origin、Sec-Fetch-Site: cross-site 或表单提交均被 403 拦截
                assert (
                    await client.post(
                        "/api/admin/mkdir",
                        json={"path": "csrf1"},
                        headers={"Origin": "https://evil.attacker.example"},
                    )
                ).status_code == 403
                assert (
                    await client.post(
                        "/api/admin/mkdir",
                        json={"path": "csrf2"},
                        headers={"Sec-Fetch-Site": "cross-site"},
                    )
                ).status_code == 403
                assert (
                    await client.post(
                        "/api/admin/mkdir",
                        content="path=csrf3",
                        headers={"Content-Type": "application/x-www-form-urlencoded"},
                    )
                ).status_code == 403

                # 7) 会话超时后自动失效
                now[0] = now[0] + timedelta(hours=3)
                assert (await client.get("/api/admin/overview")).status_code == 401

                # 8) Bearer 主 API Key 亦可直接调用管理接口
                r_bearer_ok = await client.get(
                    "/api/admin/overview",
                    headers={"Authorization": f"Bearer {cfg.api_key}"},
                )
                assert r_bearer_ok.status_code == 200

                # 9) 登录防爆破限流：单 IP 连续超过 10 次登录请求返回 429
                async with httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=app, client=("198.51.100.77", 54321)),
                    base_url="http://test",
                ) as brute:
                    codes = []
                    for i in range(11):
                        resp = await brute.post("/api/admin/auth", json={"api_key": f"guess-{i}"})
                        codes.append(resp.status_code)
                    assert codes[-1] == 429
                    assert "retry-after" in resp.headers
    finally:
        store.close()


@pytest.mark.asyncio
async def test_admin_files_directories_and_object_expiry_lifecycle(tmp_path: Path) -> None:
    app, cfg, store, fake, now = _build_admin_test_env(tmp_path)
    try:
        fake.seed("proj2/keep.txt", b"must-stay-untouched")
        fake.seed("danger.html", b"<script>alert(1)</script>", content_type="text/html")

        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test", follow_redirects=False) as client:
                assert (await client.post("/api/admin/auth", json={"api_key": cfg.api_key})).status_code == 200

                # 1) 创建空目录并重命名空目录
                assert (await client.post("/api/admin/mkdir", json={"path": "empty_folder"})).status_code == 200
                r_mv_empty = await client.post(
                    "/api/admin/move",
                    json={"src": "empty_folder", "dst": "renamed_empty", "is_dir": True},
                )
                assert r_mv_empty.status_code == 200
                assert fake.exists("renamed_empty/") and not fake.exists("empty_folder/")

                # 2) 新建带有效期的 Markdown 文件 & 在线修改默认保留原有效期
                r_txt = await client.post(
                    "/api/admin/text",
                    json={
                        "directory": "proj/docs",
                        "filename": "guide.md",
                        "content": "# 管理手册\n\n内容 v1",
                        "ttl_minutes": 120,
                    },
                )
                assert r_txt.status_code == 200
                orig_exp = r_txt.json()["expires_at"]
                assert orig_exp is not None

                # 读取文本同时获得 Markdown 安全渲染 HTML 与 expires_at
                r_read = await client.get("/api/admin/text", params={"key": "proj/docs/guide.md"})
                assert r_read.status_code == 200
                assert "<h1>管理手册</h1>" in r_read.json()["html"]
                assert r_read.json()["expires_at"] == orig_exp

                # 在线编辑保存后，未传新有效期时自动保留原到期时间！
                r_edit = await client.post(
                    "/api/admin/text",
                    json={
                        "directory": "proj/docs",
                        "filename": "guide.md",
                        "content": "# 管理手册\n\n内容 v2",
                        "allow_overwrite": True,
                    },
                )
                assert r_edit.status_code == 200
                assert r_edit.json()["expires_at"] == orig_exp

                # 3) 上传规划支持分钟级有效期，列表返回文件级 expires_at
                r_up = await client.post(
                    "/api/admin/upload/plan",
                    json={
                        "directory": "proj/docs",
                        "filename": "temp.bin",
                        "size_bytes": 512,
                        "ttl_minutes": 30,
                    },
                )
                assert r_up.status_code == 200
                assert r_up.json()["object_expires_at"] is not None
                fake.seed("proj/docs/temp.bin", b"binary-payload")

                r_list = await client.get("/api/admin/files", params={"path": "proj/docs"})
                assert r_list.status_code == 200
                by_name = {e["name"]: e for e in r_list.json()["entries"]}
                assert by_name["guide.md"]["expires_at"] == orig_exp
                assert by_name["temp.bin"]["expiry_remaining_seconds"] == 1800

                # 4) 整个目录重命名/移动：子文件与各自的有效期计划完整迁移，且不误伤兄弟目录 proj2！
                r_mv_dir = await client.post(
                    "/api/admin/move",
                    json={"src": "proj", "dst": "archive/proj_2026", "is_dir": True},
                )
                assert r_mv_dir.status_code == 200
                assert fake.exists("archive/proj_2026/docs/guide.md")
                assert not fake.exists("proj/docs/guide.md")
                assert store.get_expiry("archive/proj_2026/docs/guide.md") is not None
                assert store.get_expiry("proj/docs/guide.md") is None
                assert fake.exists("proj2/keep.txt")

                # 5) 针对整个目录批量修改有效期 & 清除有效期（且精确隔离前缀）
                r_dir_exp = await client.post(
                    "/api/admin/expiries",
                    json={"dirs": ["archive/proj_2026"], "ttl_minutes": 60},
                )
                assert r_dir_exp.status_code == 200 and r_dir_exp.json()["affected"] == 2
                assert store.get_expiry("proj2/keep.txt") is None  # 绝不触碰其他目录

                # 将 guide.md 改为永久保留，仅保留 temp.bin 60 分钟后过期
                r_clear = await client.post(
                    "/api/admin/expiries",
                    json={"files": ["archive/proj_2026/docs/guide.md"], "clear": True},
                )
                assert r_clear.status_code == 200 and r_clear.json()["cleared"] is True
                assert store.get_expiry("archive/proj_2026/docs/guide.md") is None

                # 6) XSS 防护与预签名直链
                r_xss = await client.get("/api/admin/download", params={"key": "danger.html", "mode": "inline"})
                assert r_xss.status_code == 302
                assert fake.get_presigns[-1]["cd"].startswith("attachment;")

                r_ps = await client.post(
                    "/api/admin/presign-download",
                    json={"paths": ["archive/proj_2026/docs/guide.md", "proj2/keep.txt"], "expires_minutes": 120},
                )
                assert r_ps.status_code == 200 and len(r_ps.json()["items"]) == 2

                # 7) 推进时间 61 分钟 -> 查看 due 状态并手动执行 Janitor 立即清理过期文件
                now[0] = now[0] + timedelta(minutes=61)
                r_due = await client.get("/api/admin/expiries", params={"status": "due"})
                assert r_due.status_code == 200
                assert [x["path"] for x in r_due.json()["items"]] == ["archive/proj_2026/docs/temp.bin"]

                r_jan = await client.post("/api/admin/janitor", json={})
                assert r_jan.status_code == 200
                assert r_jan.json()["stats"]["expired_files_deleted"] == 1
                assert not fake.exists("archive/proj_2026/docs/temp.bin")
                assert fake.exists("archive/proj_2026/docs/guide.md")  # 永久保留文件完好无损

                # 8) 管理端退出登录
                assert (await client.post("/api/admin/logout", json={})).status_code == 200
                assert (await client.get("/api/admin/files")).status_code == 401
    finally:
        store.close()


@pytest.mark.asyncio
async def test_admin_upload_key_and_share_link_full_management(tmp_path: Path) -> None:
    app, cfg, store, fake, now = _build_admin_test_env(tmp_path)
    try:
        fake.seed("releases/v2.tar.gz", b"release-binary", content_type="application/gzip")

        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test", follow_redirects=False) as client:
                assert (await client.post("/api/admin/auth", json={"api_key": cfg.api_key})).status_code == 200

                # 1) 创建 Upload Key（支持 >30 天长有效期，如 90 天）
                r_uk = await client.post(
                    "/api/admin/grants",
                    json={
                        "kind": "upload",
                        "directory": "partner_inbox",
                        "ttl_minutes": 90 * 1440,
                        "max_size_mb": 20,
                        "max_total_mb": 100,
                        "max_files": 5,
                        "note": "合作方模型投递",
                    },
                )
                assert r_uk.status_code == 201
                uk_id = r_uk.json()["grant"]["id"]
                uk_token = r_uk.json()["secret"]["token"]
                assert uk_token.startswith(f"ukey_{uk_id}_")

                # 修改 Upload Key 配额与备注
                r_uk_upd = await client.patch(
                    f"/api/admin/grants/{uk_id}",
                    json={"max_size_mb": 50, "max_files": 10, "note": "扩容至50MB"},
                )
                assert r_uk_upd.status_code == 200
                assert r_uk_upd.json()["grant"]["max_size_mb"] == 50
                assert r_uk_upd.json()["grant"]["max_files"] == 10
                assert r_uk_upd.json()["grant"]["note"] == "扩容至50MB"

                # 2) 创建单文件 Share Link（带提取码 + max_downloads=1 阅后即焚）
                r_sh = await client.post(
                    "/api/admin/grants",
                    json={
                        "kind": "share",
                        "file_path": "releases/v2.tar.gz",
                        "ttl_minutes": 60,
                        "passcode": "8848",
                        "max_downloads": 1,
                        "note": "发版包链接",
                    },
                )
                assert r_sh.status_code == 201
                sh_id = r_sh.json()["grant"]["id"]
                sh_url = r_sh.json()["secret"]["url"]
                direct_url = r_sh.json()["secret"]["direct_url"]
                sh_path = urlparse(sh_url).path  # /s/share_...
                d_path = urlparse(direct_url).path  # /d/share_...
                sh_token = sh_path.rsplit("/", 1)[-1]

                # stat_file 能看到关联的有效 Share Link
                r_stat = await client.get("/api/admin/stat", params={"key": "releases/v2.tar.gz"})
                assert r_stat.status_code == 200
                assert any(g["id"] == sh_id for g in r_stat.json()["related_grants"])

                # 匿名访客用提取码解锁并下载 1 次成功，第 2 次受限返回 410
                async with httpx.AsyncClient(transport=transport, base_url="http://test", follow_redirects=False) as guest:
                    assert (await guest.get(d_path)).status_code == 302  # 跳回 /s/ 输入提取码
                    assert (await guest.post(f"/api/share/{sh_token}/unlock", json={"passcode": "8848"})).status_code == 200
                    assert (await guest.get(d_path)).status_code == 302
                    assert (await guest.get(d_path)).status_code == 410  # 已达 1 次上限

                    # 3) 管理员在后台为该 Share Link 扩容下载次数并取消提取码保护，同时在过期后延期恢复！
                    now[0] = now[0] + timedelta(minutes=90)  # 使原 60m 链接自然过期
                    assert (await guest.get(d_path)).status_code == 401

                # 后台筛选 expired 状态可见该过期 Share Link
                r_exp_grants = await client.get("/api/admin/grants", params={"kind": "share", "status": "expired"})
                assert any(g["id"] == sh_id for g in r_exp_grants.json()["grants"])

                # 管理员延期 24 小时 + 扩容到 5 次下载 + 清空提取码（改为免密公开直下！）
                new_exp = (now[0] + timedelta(hours=24)).isoformat()
                r_sh_upd = await client.patch(
                    f"/api/admin/grants/{sh_id}",
                    json={"expires_at": new_exp, "max_downloads": 5, "passcode": ""},
                )
                assert r_sh_upd.status_code == 200
                assert r_sh_upd.json()["grant"]["status"] == "active"
                assert r_sh_upd.json()["grant"]["has_passcode"] is False

                # 全新匿名访客无需提取码即可直接通过原 /d/ 短链下载！
                async with httpx.AsyncClient(transport=transport, base_url="http://test", follow_redirects=False) as guest2:
                    r_d_again = await guest2.get(d_path)
                    assert r_d_again.status_code == 302
                    assert r_d_again.headers["location"].startswith("https://fake-tos.example.com/get/releases/v2.tar.gz")

                # 4) 吊销凭据后立即失效，且禁止对已吊销凭据再做延期恢复
                assert (await client.post(f"/api/admin/grants/{sh_id}/revoke", json={})).status_code == 200
                async with httpx.AsyncClient(transport=transport, base_url="http://test", follow_redirects=False) as guest3:
                    assert (await guest3.get(d_path)).status_code == 401

                r_rev_patch = await client.patch(
                    f"/api/admin/grants/{sh_id}",
                    json={"ttl_minutes": 1440},
                )
                assert r_rev_patch.status_code == 409

                # 5) 彻底删除已吊销记录 & 查询审计日志
                assert (await client.delete(f"/api/admin/grants/{sh_id}")).status_code == 200
                all_ids = {g["id"] for g in (await client.get("/api/admin/grants")).json()["grants"]}
                assert sh_id not in all_ids and uk_id in all_ids

                r_aud = await client.get("/api/admin/audit", params={"q": sh_id})
                assert r_aud.status_code == 200
                actions = {x["action"] for x in r_aud.json()["logs"]}
                assert {"create_share_link", "update_grant", "revoke_grant", "delete_grant"} <= actions
    finally:
        store.close()


@pytest.mark.asyncio
async def test_admin_review_fixes_regressions(tmp_path: Path) -> None:
    app, cfg, store, fake, now = _build_admin_test_env(tmp_path)
    try:
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test", follow_redirects=False) as client:
                # 会话服务端吊销：登出后旧 Cookie 立即失效（即便 Cookie 本身未过期）
                r = await client.post("/api/admin/auth", json={"api_key": cfg.api_key})
                assert r.status_code == 200
                saved_cookie = client.cookies.get("rdos_admin_sess", path="/api/admin")
                assert saved_cookie
                assert (await client.get("/api/admin/overview")).status_code == 200
                assert (await client.post("/api/admin/logout", json={})).status_code == 200
                replay = httpx.AsyncClient(transport=transport, base_url="http://test")
                replay.cookies.set("rdos_admin_sess", saved_cookie, path="/api/admin")
                assert (await replay.get("/api/admin/overview")).status_code == 401
                await replay.aclose()

                # 同源 Origin 正向放行；无关非 Bearer Authorization 头在有会话时回落 Cookie（含 /session 与 /overview）
                assert (await client.post("/api/admin/auth", json={"api_key": cfg.api_key})).status_code == 200
                ok = await client.post(
                    "/api/admin/mkdir", json={"path": "origin_ok"}, headers={"Origin": "https://files.example.com"}
                )
                assert ok.status_code == 200
                assert (
                    await client.get("/api/admin/session", headers={"Authorization": "Basic Zm9vOmJhcg=="})
                ).json()["authenticated"] is True
                assert (await client.get("/api/admin/overview", headers={"Authorization": "Basic Zm9vOmJhcg=="})).status_code == 200
                # 显式传入错误的 Bearer token 时绝不静默回落 Cookie，必须严格返回 401
                assert (
                    await client.get("/api/admin/overview", headers={"Authorization": "Bearer ukey_1234_wrong"})
                ).status_code == 401
                assert (
                    await client.get("/api/admin/session", headers={"Authorization": "Bearer ukey_1234_wrong"})
                ).status_code == 401

                # 幽灵有效期：目标不存在时新建不继承；已过期记录不会回写到编辑后的文件
                store.schedule_expiry("ghost/new.md", now[0] - timedelta(hours=1))
                r1 = await client.post(
                    "/api/admin/text", json={"directory": "ghost", "filename": "new.md", "content": "v1"}
                )
                assert r1.status_code == 200 and r1.json()["expires_at"] is None
                assert store.get_expiry("ghost/new.md") is None

                await client.post(
                    "/api/admin/text",
                    json={"directory": "ghost", "filename": "e.md", "content": "a", "ttl_minutes": 30},
                )
                now[0] = now[0] + timedelta(minutes=45)  # 已到期但 janitor 尚未运行
                r2 = await client.post(
                    "/api/admin/text", json={"directory": "ghost", "filename": "e.md", "content": "b"}
                )
                assert r2.json()["expires_at"] is None
                assert (await client.post("/api/admin/janitor", json={})).json()["stats"]["expired_files_deleted"] == 0
                assert fake.exists("ghost/e.md")

                # 上传计划有效期上限
                too_far = (now[0] + timedelta(days=4000)).isoformat()
                r3 = await client.post(
                    "/api/admin/upload/plan",
                    json={"directory": "x", "filename": "f.bin", "size_bytes": 1, "expires_at": too_far},
                )
                assert r3.status_code == 400

                # 分片覆盖上传清除旧有效期
                fake.seed("big/old.bin", b"old")
                store.schedule_expiry("big/old.bin", now[0] + timedelta(hours=1))
                r4 = await client.post(
                    "/api/admin/upload/plan",
                    json={
                        "directory": "big", "filename": "old.bin", "size_bytes": 8 << 20,
                        "part_size_mb": 5, "allow_overwrite": True,
                    },
                )
                assert r4.status_code == 200 and r4.json()["mode"] == "multipart"
                assert store.get_expiry("big/old.bin") is None

                # 目录迁移：保留嵌套空目录；同步改写授权路径；失败不丢源
                fake.seed("src/a.txt", b"A")
                fake.seed("src/deep/b.txt", b"B")
                fake.seed("src/empty/", b"", content_type="application/x-directory")
                fake.seed("src/deep/inner_empty/", b"", content_type="application/x-directory")
                fake.seed("src/solo.txt", b"S")
                _, dir_grant = store.create_grant(kind="upload", directory="src/deep", ttl=timedelta(hours=1))
                _, file_grant = store.create_grant(
                    kind="share", directory="src", target_file="src/solo.txt", ttl=timedelta(hours=1)
                )
                r5 = await client.post(
                    "/api/admin/move", json={"src": "src", "dst": "moved/dst", "is_dir": True}
                )
                assert r5.status_code == 200
                assert fake.exists("moved/dst/empty/") and fake.exists("moved/dst/deep/inner_empty/")
                assert not any(k.startswith("src/") for k in fake.objects)
                assert store.get_grant(dir_grant.id).directory == "moved/dst/deep"
                g2 = store.get_grant(file_grant.id)
                assert g2.directory == "moved/dst" and g2.target_file == "moved/dst/solo.txt"

                # 单文件移动同步改写单文件分享
                r6 = await client.post(
                    "/api/admin/move", json={"src": "moved/dst/solo.txt", "dst": "other/solo2.txt"}
                )
                assert r6.status_code == 200
                g3 = store.get_grant(file_grant.id)
                assert g3.target_file == "other/solo2.txt" and g3.directory == "other"

                # 根目录批量有效期仍需 allow_root（服务端防线）
                r7 = await client.post("/api/admin/expiries", json={"dirs": [""], "ttl_minutes": 60})
                assert r7.status_code == 400

                # SPACE 短码延期被占用冲突 -> 409
                _, sp_old = store.create_space_key(directory="s1", ttl=timedelta(minutes=10), custom_key="dupcode9")
                now[0] = now[0] + timedelta(minutes=20)
                store.create_space_key(directory="s2", ttl=timedelta(hours=1), custom_key="dupcode9")
                r8 = await client.patch(
                    f"/api/admin/grants/{sp_old.id}", json={"expires_at": (now[0] + timedelta(hours=2)).isoformat()}
                )
                assert r8.status_code == 409
    finally:
        store.close()


@pytest.mark.asyncio
async def test_admin_multipart_upload_chain_and_root_prefix(tmp_path: Path) -> None:
    now = [datetime(2026, 12, 2, 2, 0, tzinfo=timezone.utc)]
    cfg = Config(
        api_key="master-admin-api-key-0123456789abcdef",
        addr=":8080",
        host="127.0.0.1",
        port=8080,
        public_url="https://files.example.com",
        db_path=str(tmp_path / "prefixed.db"),
        endpoint="https://tos-s3-cn-beijing.volces.com",
        public_endpoint="",
        region="cn-beijing",
        access_key="ak",
        secret_key="sk",
        bucket="rdos-prefixed",
        root_prefix="exchange/",
        rate_limit_rpm=0,
    )
    store = Store(cfg.db_path, now_fn=lambda: now[0])
    fake = FakeObjectStore()
    app = create_app(cfg, store, fake, enable_janitor=False)
    app.state.service.now = lambda: now[0]
    try:
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                assert (await client.post("/api/admin/auth", json={"api_key": cfg.api_key})).status_code == 200

                # 1) 分片上传完整链路：plan -> part-urls -> complete
                r_plan = await client.post(
                    "/api/admin/upload/plan",
                    json={"directory": "dataset", "filename": "bundle.tar", "size_bytes": 12 << 20, "part_size_mb": 5, "ttl_minutes": 90},
                )
                assert r_plan.status_code == 200 and r_plan.json()["mode"] == "multipart"
                uid = r_plan.json()["upload_id"]
                assert r_plan.json()["part_count"] == 3

                r_parts = await client.post(
                    "/api/admin/upload/part-urls",
                    json={"directory": "dataset", "filename": "bundle.tar", "upload_id": uid, "part_numbers": [1, 2, 3]},
                )
                assert r_parts.status_code == 200 and len(r_parts.json()["parts"]) == 3

                fake.seed_part(uid, 1, 5 << 20, '"et1"')
                fake.seed_part(uid, 2, 5 << 20, '"et2"')
                fake.seed_part(uid, 3, 2 << 20, '"et3"')

                r_comp = await client.post(
                    "/api/admin/upload/complete",
                    json={"directory": "dataset", "filename": "bundle.tar", "upload_id": uid},
                )
                assert r_comp.status_code == 200 and r_comp.json()["size"] == (12 << 20)

                # 2) 在途分片查看与中止清理 (/api/admin/uploads & /api/admin/uploads/abort)
                r_plan2 = await client.post(
                    "/api/admin/upload/plan",
                    json={"directory": "dataset", "filename": "orphan.tar", "size_bytes": 10 << 20, "part_size_mb": 5},
                )
                uid2 = r_plan2.json()["upload_id"]
                r_mpus = await client.get("/api/admin/uploads")
                assert r_mpus.status_code == 200 and any(u["upload_id"] == uid2 for u in r_mpus.json()["uploads"])

                r_ab = await client.post("/api/admin/uploads/abort", json={"path": "dataset/orphan.tar", "upload_id": uid2})
                assert r_ab.status_code == 200
                assert (await client.get("/api/admin/uploads")).json()["uploads"] == []

                # 3) root_prefix="exchange/" 下文件列表、stat、目录迁移与到期清理全链路一致
                r_stat = await client.get("/api/admin/stat", params={"key": "dataset/bundle.tar"})
                assert r_stat.status_code == 200 and r_stat.json()["expires_at"] is not None

                assert (await client.post("/api/admin/move", json={"src": "dataset", "dst": "dataset_v2", "is_dir": True})).status_code == 200
                now[0] = now[0] + timedelta(minutes=120)
                r_jan = await client.post("/api/admin/janitor", json={})
                assert r_jan.json()["stats"]["expired_files_deleted"] == 1
                assert not fake.exists("dataset_v2/bundle.tar")
    finally:
        store.close()
