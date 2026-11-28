from __future__ import annotations

import json
from datetime import timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest

from rdos.app import create_app
from rdos.cli import compute_sha256
from rdos.config import Config
from rdos.store import KIND_DROP, KIND_SHARE, KIND_UPLOAD, Store
from tests.fakestore import FakeObjectStore


def _build_test_app(tmp_path: Path, *, rate_limit_rpm: int = 0):
    cfg = Config(
        api_key="master-key-0123456789abcdef",
        addr=":8080",
        host="127.0.0.1",
        port=8080,
        public_url="https://files.example.com",
        db_path=str(tmp_path / "app.db"),
        endpoint="https://tos-s3-cn-beijing.volces.com",
        public_endpoint="",
        region="cn-beijing",
        access_key="ak",
        secret_key="sk",
        bucket="rdos-test",
        root_prefix="",
        rate_limit_rpm=rate_limit_rpm,
    )
    store = Store(cfg.db_path)
    fake = FakeObjectStore()
    app = create_app(cfg, store, fake, enable_janitor=False)
    return app, cfg, store, fake


def _parse_mcp_resp(resp: httpx.Response) -> dict[str, Any]:
    ctype = resp.headers.get("content-type", "")
    if "text/event-stream" in ctype:
        last = None
        for line in resp.text.splitlines():
            if line.startswith("data:"):
                raw = line[5:].strip()
                if raw:
                    last = json.loads(raw)
        assert last is not None, resp.text
        return last
    return resp.json()


async def _mcp_call(
    client: httpx.AsyncClient,
    token: str,
    method: str,
    params: dict[str, Any] | None = None,
    req_id: int = 1,
) -> tuple[int, dict[str, Any]]:
    payload: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
    if params is not None:
        payload["params"] = params
    r = await client.post(
        "/mcp",
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
        },
        json=payload,
    )
    if r.status_code != 200:
        return r.status_code, r.json()
    return r.status_code, _parse_mcp_resp(r)


@pytest.mark.asyncio
async def test_mcp_streamable_http_roles_annotations_and_end_to_end(tmp_path: Path) -> None:
    app, cfg, store, fake = _build_test_app(tmp_path)
    try:
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                # 1) 无凭据 -> 401
                r = await client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
                assert r.status_code == 401

                # 2) PowerUser 列出全部 24 个工具，且均携带 ToolAnnotations
                code, body = await _mcp_call(client, cfg.api_key, "tools/list")
                assert code == 200
                tools = body["result"]["tools"]
                names = {t["name"] for t in tools}
                assert len(tools) == 24
                assert {"create_share_link", "create_drop_link", "resume_upload", "write_text_file", "query_audit_logs"} <= names
                by_name = {t["name"]: t for t in tools}
                assert by_name["list_files"]["annotations"]["readOnlyHint"] is True
                assert by_name["delete_tree"]["annotations"]["destructiveHint"] is True

                # 3) 通过 MCP 写入小文件 -> stat -> 读取 -> 建上传 key
                code, body = await _mcp_call(
                    client,
                    cfg.api_key,
                    "tools/call",
                    {"name": "write_text_file", "arguments": {"directory": "proj", "filename": "hello.txt", "content": "hi rdos"}},
                )
                assert code == 200 and not body["result"]["isError"]
                assert body["result"]["structuredContent"]["file"]["path"] == "proj/hello.txt"

                code, body = await _mcp_call(
                    client,
                    cfg.api_key,
                    "tools/call",
                    {"name": "create_upload_key", "arguments": {"directory": "proj", "max_size_mb": 10}},
                )
                assert code == 200 and not body["result"]["isError"]
                utok = body["result"]["structuredContent"]["token"]

                # 4) Uploader 仅看到 10 个受限工具，且禁止调用 power 工具
                code, body = await _mcp_call(client, utok, "tools/list")
                assert code == 200
                u_tools = {t["name"] for t in body["result"]["tools"]}
                assert len(u_tools) == 10
                assert "delete_file" not in u_tools and "create_share_link" not in u_tools

                code, body = await _mcp_call(
                    client,
                    utok,
                    "tools/call",
                    {"name": "delete_file", "arguments": {"path": "hello.txt"}},
                )
                assert code == 200 and body["result"]["isError"] is True

                # 5) Uploader 读取授权目录内文件（相对路径）
                code, body = await _mcp_call(
                    client,
                    utok,
                    "tools/call",
                    {"name": "read_text_file", "arguments": {"path": "hello.txt"}},
                )
                assert code == 200 and not body["result"]["isError"]
                assert body["result"]["structuredContent"]["content"] == "hi rdos"

                # 6) 审计日志记录了操作
                code, body = await _mcp_call(
                    client,
                    cfg.api_key,
                    "tools/call",
                    {"name": "query_audit_logs", "arguments": {"limit": 10}},
                )
                assert code == 200 and len(body["result"]["structuredContent"]["logs"]) >= 2
    finally:
        store.close()


@pytest.mark.asyncio
async def test_web_share_security_passcode_max_downloads_and_drop(tmp_path: Path) -> None:
    app, cfg, store, fake = _build_test_app(tmp_path)
    try:
        fake.seed("proj", b"OUTSIDE-SIBLING-SECRET")
        fake.seed("proj/a/one.txt", b"hello", content_type="text/plain")
        fake.seed("proj/xss.html", b"<script>alert(1)</script>", content_type="text/html")
        fake.seed("proj/proj/nested.txt", b"nested-ok", content_type="text/plain")
        fake.seed("other/x.txt", b"secret")

        dir_tok, _ = store.create_grant(kind=KIND_SHARE, directory="proj", ttl=timedelta(hours=1), note="目录分享")
        file_tok, _ = store.create_grant(
            kind=KIND_SHARE,
            directory="proj/a",
            target_file="proj/a/one.txt",
            ttl=timedelta(hours=1),
            passcode="9527",
            max_downloads=1,
        )
        drop_tok, _ = store.create_grant(
            kind=KIND_DROP,
            directory="inbox",
            ttl=timedelta(hours=1),
            max_size_mb=50,
            blind=True,
        )

        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test", follow_redirects=False) as client:
                # Health & Ready
                assert (await client.get("/healthz")).status_code == 200
                assert (await client.get("/readyz")).status_code == 200

                # 分享页安全头齐全
                r_page = await client.get(f"/s/{dir_tok}")
                assert r_page.status_code == 200
                assert r_page.headers["cache-control"] == "no-store"
                assert r_page.headers["x-frame-options"] == "DENY"
                assert "content-security-policy" in r_page.headers

                # 同名外部文件 "proj" 绝不能被越权下载！
                r_esc = await client.get(f"/api/share/{dir_tok}/download?key=proj")
                assert r_esc.status_code == 404

                # 同名内部目录 proj/proj/nested.txt 正常可访问
                r_nested = await client.get(f"/api/share/{dir_tok}/list?path=proj")
                assert r_nested.status_code == 200
                assert r_nested.json()["entries"][0]["path"] == "proj/nested.txt"

                # XSS 防护：.html 请求 inline 强制降级为 attachment
                r_xss = await client.get(f"/api/share/{dir_tok}/download?key=xss.html&mode=inline")
                assert r_xss.status_code == 302
                assert r_xss.headers["cache-control"] == "no-store"
                assert r_xss.headers["referrer-policy"] == "no-referrer"
                assert fake.get_presigns[-1]["cd"].startswith("attachment;")

                # 提取码 + 单文件短链 /d/ + max_downloads=1（阅后即焚）
                r_meta = await client.get(f"/api/share/{file_tok}/meta")
                assert r_meta.status_code == 200 and r_meta.json()["locked"] is True
                assert "file" not in r_meta.json()  # 未解锁不泄露文件名

                # 未解锁访问 /d/ 跳回 /s/ 输提取码
                r_d_locked = await client.get(f"/d/{file_tok}")
                assert r_d_locked.status_code == 302 and r_d_locked.headers["location"] == f"/s/{file_tok}"

                # 错误提取码 403；正确提取码下发 HttpOnly cookie
                assert (await client.post(f"/api/share/{file_tok}/unlock", json={"passcode": "0000"})).status_code == 403
                r_ok = await client.post(f"/api/share/{file_tok}/unlock", json={"passcode": "9527"})
                assert r_ok.status_code == 200

                # 解锁后第 1 次 /d/ 下载成功 (302)，第 2 次达到上限返回 410 Gone
                r_d1 = await client.get(f"/d/{file_tok}")
                assert r_d1.status_code == 302 and r_d1.headers["location"].startswith("https://fake-tos.example.com/get/proj/a/one.txt")
                r_d2 = await client.get(f"/d/{file_tok}")
                assert r_d2.status_code == 410

                # Web 拖拽上传投放页 (/u/{token})：盲投禁止 list，允许 plan
                assert (await client.get(f"/u/{drop_tok}")).status_code == 200
                assert (await client.get(f"/api/drop/{drop_tok}/list")).status_code == 403
                r_plan = await client.post(
                    f"/api/drop/{drop_tok}/plan",
                    json={"filename": "submit.zip", "size_bytes": 1024},
                )
                assert r_plan.status_code == 200
                assert r_plan.json()["mode"] == "direct"
                assert fake.put_presigns[-1]["path"] == "inbox/submit.zip"
                assert fake.put_presigns[-1]["content_length"] == 1024
    finally:
        store.close()


@pytest.mark.asyncio
async def test_rate_limit_middleware_and_cli_helper(tmp_path: Path) -> None:
    app, _, store, _ = _build_test_app(tmp_path, rate_limit_rpm=2)
    try:
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                assert (await client.get("/")).status_code == 200
                assert (await client.get("/")).status_code == 200
                r3 = await client.get("/")
                assert r3.status_code == 429 and "retry-after" in r3.headers
                # /healthz 不受限流影响
                assert (await client.get("/healthz")).status_code == 200
    finally:
        store.close()

    f = tmp_path / "sample.bin"
    f.write_bytes(b"rdos-python")
    assert len(compute_sha256(f)) == 64
