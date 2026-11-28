"""Markdown 弹层预览回归：渲染安全语义、类型判定、分享/工作区接口与访问控制。"""

from __future__ import annotations

from datetime import timedelta
from html.parser import HTMLParser
from pathlib import Path

import httpx
import pytest

from rdos import web as rdos_web
from rdos.auth import ROLE_SHARE, AuthInfo
from rdos.markdown import render_markdown
from rdos.paths import is_safe_inline_preview, preview_kind
from rdos.service import NotFoundError, Service
from rdos.store import KIND_SHARE
from test_mcp_and_web import _build_test_app


MD_DOC = "\n".join(
    [
        "# 项目说明",
        "",
        "段落带 **加粗**、*斜体*、`代码` 与 [链接](https://example.com)。",
        "",
        "> 引用内容",
        "",
        "- 项目一",
        "- 项目二",
        "",
        "1. 第一",
        "2. 第二",
        "",
        "```python",
        "print('hi')",
        "```",
        "",
        "| A | B |",
        "|---|:-:|",
        "| 1 | 2 |",
    ]
)


class _DomScanner(HTMLParser):
    """极简 DOM 采集：记录开始标签的 tag/attrs 与其紧邻内部文本，供语义断言。"""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.elements: list[dict] = []
        self._cur: dict | None = None

    def handle_starttag(self, tag, attrs) -> None:
        el = {"tag": tag, "attrs": dict(attrs), "text": ""}
        self.elements.append(el)
        self._cur = el

    def handle_endtag(self, tag) -> None:
        if self._cur is not None and self._cur["tag"] == tag:
            self._cur = None

    def handle_data(self, data) -> None:
        if self._cur is not None:
            self._cur["text"] += data


def _dom(html_str: str) -> list[dict]:
    scanner = _DomScanner()
    scanner.feed(html_str)
    return scanner.elements


# ---------------- 渲染器：本回归涉及的语义与安全 ----------------


def test_render_markdown_heading_list_and_reference_link():
    dom = _dom(render_markdown("# C#\n\n- 甲\n- 乙\n"))
    h1 = [el for el in dom if el["tag"] == "h1"]
    assert len(h1) == 1 and h1[0]["text"] == "C#"
    lis = [el for el in dom if el["tag"] == "li"]
    assert [el["text"] for el in lis] == ["甲", "乙"]
    assert any(el["tag"] == "ul" for el in dom)

    links = [
        el for el in _dom(render_markdown("[标签][ref]\n\n[ref]: https://example.com\n")) if el["tag"] == "a"
    ]
    assert len(links) == 1
    assert links[0]["attrs"]["href"] == "https://example.com"
    assert links[0]["text"] == "标签"


def test_render_markdown_escapes_html_and_dangerous_urls():
    out = render_markdown(
        "<script>alert(1)</script>\n\n[x](javascript:alert(1))\n\n![i](vbscript:alert(2))\n"
    )
    dom = _dom(out)
    assert not any(el["tag"] == "script" for el in dom)  # 原始 HTML 不产出可执行元素
    assert "&lt;script&gt;" in out  # 以转义文本展示
    for el in dom:
        href = el["attrs"].get("href", "").lower()
        src = el["attrs"].get("src", "").lower()
        assert not href.startswith(("javascript:", "vbscript:", "data:text"))
        assert not src.startswith(("javascript:", "vbscript:", "data:text"))


# ---------------- 类型判定 ----------------


def test_preview_kind_markdown_variants():
    assert preview_kind("README.md") == "markdown"
    assert preview_kind("Readme.MD") == "markdown"
    assert preview_kind("notes.markdown") == "markdown"
    assert preview_kind("Notes.MARKDOWN") == "markdown"
    assert preview_kind("a.md", "text/plain") == "markdown"
    assert preview_kind("a.md", "text/markdown; charset=utf-8") == "markdown"
    assert preview_kind("a.md", "application/octet-stream") == "markdown"
    assert preview_kind("a.md", "") == "markdown"
    assert is_safe_inline_preview("a.md", "application/octet-stream") is True
    # 活跃文档依旧禁止 / 其他类型不受影响
    assert preview_kind("a.md", "text/html") == "none"
    assert preview_kind("evil.html") == "none"
    assert preview_kind("a.txt") == "text"
    assert preview_kind("a.md", "image/png") == "image"


# ---------------- 服务层：单文件授权绑定 ----------------


def test_read_text_file_binds_single_file_grant(tmp_path: Path):
    _app, cfg, store, fake = _build_test_app(tmp_path)
    try:
        fake.seed("proj/docs/readme.md", b"# Hi\n", content_type="text/markdown")
        fake.seed("proj/docs/sibling.md", b"# Sibling\n", content_type="text/markdown")
        _, grant = store.create_grant(
            kind=KIND_SHARE,
            directory="proj/docs",
            target_file="proj/docs/readme.md",
            ttl=timedelta(hours=1),
        )
        svc = Service(cfg, store, fake)
        auth = AuthInfo(role=ROLE_SHARE, scope=grant.directory, key_id=grant.id, grant=grant)

        # 任意入参（即便真实存在的兄弟文件）绝不能被读取
        with pytest.raises(NotFoundError):
            svc.read_text_file(auth, "sibling.md")
        with pytest.raises(NotFoundError):
            svc.read_text_file(auth, "../docs/sibling.md")

        text, fi = svc.read_text_file(auth, "readme.md")
        assert text == "# Hi\n"
        assert fi.path == "readme.md"
    finally:
        store.close()


# ---------------- Web 集成：分享页 Markdown 弹层接口 ----------------


@pytest.mark.asyncio
async def test_share_markdown_text_endpoint_security_and_quota(tmp_path: Path):
    _app, _cfg, store, fake = _build_test_app(tmp_path)
    try:
        fake.seed("proj/docs/README.md", MD_DOC.encode("utf-8"), content_type="text/markdown")
        fake.seed("proj/docs/old.MD", "旧文件 plain 存储".encode("utf-8"), content_type="application/octet-stream")
        fake.seed("proj/docs/other.txt", b"plain text", content_type="text/plain")
        fake.seed("proj/docs/big.md", b"x" * 600_000, content_type="text/markdown")
        fake.seed("proj/docs/bad.md", b"\xff\xfe\x00bad", content_type="text/markdown")
        fake.seed("outside/x.md", b"OUTSIDE", content_type="text/markdown")

        dir_tok, _ = store.create_grant(
            kind=KIND_SHARE, directory="proj", ttl=timedelta(hours=1), note="目录分享"
        )
        file_tok, _ = store.create_grant(
            kind=KIND_SHARE,
            directory="proj/docs",
            target_file="proj/docs/README.md",
            ttl=timedelta(hours=1),
            passcode="9527",
            max_downloads=2,
        )

        async with _app.router.lifespan_context(_app):
            transport = httpx.ASGITransport(app=_app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test", follow_redirects=False) as client:
                # 列表元信息带 markdown 类别
                r_list = await client.get(f"/api/share/{dir_tok}/list", params={"path": "docs"})
                assert r_list.status_code == 200
                by_name = {e["name"]: e for e in r_list.json()["entries"]}
                md_entry = by_name["README.md"]
                assert md_entry["preview_kind"] == "markdown"
                assert md_entry["previewable"] is True
                assert by_name["old.MD"]["preview_kind"] == "markdown"
                assert by_name["other.txt"]["preview_kind"] == "text"

                # 未解锁的单文件分享拒绝预览
                r_locked = await client.get(f"/api/share/{file_tok}/text")
                assert r_locked.status_code == 403
                assert (await client.get(f"/api/share/{file_tok}/meta")).json()["locked"] is True

                # 解锁
                assert (
                    await client.post(f"/api/share/{file_tok}/unlock", json={"passcode": "0000"})
                ).status_code == 403
                assert (
                    await client.post(f"/api/share/{file_tok}/unlock", json={"passcode": "9527"})
                ).status_code == 200

                # 单文件 Markdown 预览：默认返回绑定目标（忽略入参），只读响应仅含 UI 所需字段
                r1 = await client.get(f"/api/share/{file_tok}/text")
                assert r1.status_code == 200
                j1 = r1.json()
                assert j1["name"] == "README.md"
                assert "content" not in j1
                dom = _dom(j1["html"])
                assert [el["text"] for el in dom if el["tag"] == "h1"] == ["项目说明"]
                assert "项目一" in [el["text"] for el in dom if el["tag"] == "li"]
                assert any(el["attrs"].get("href") == "https://example.com" for el in dom if el["tag"] == "a")
                assert any(el["tag"] == "blockquote" for el in dom)
                assert any(el["tag"] == "pre" for el in dom)
                assert any(el["tag"] == "table" for el in dom)

                # 恶意 key 无法读取兄弟文件（单文件绑定），仍返回绑定目标
                r_evil = await client.get(f"/api/share/{file_tok}/text?key=sibling.md")
                assert r_evil.status_code == 200
                assert r_evil.json()["name"] == "README.md"

                # max_downloads=2 已耗尽 → 410（快速路径与原子计数同判）
                r_over = await client.get(f"/api/share/{file_tok}/text")
                assert r_over.status_code == 410

                # 目录分享的 Markdown 预览（同源读取 + 渲染）
                r_md = await client.get(f"/api/share/{dir_tok}/text?key=docs/README.md")
                assert r_md.status_code == 200
                assert "<h1>项目说明</h1>" in r_md.json()["html"]
                r_old = await client.get(f"/api/share/{dir_tok}/text?key=docs/old.MD")
                assert r_old.status_code == 200
                assert "<p>旧文件 plain 存储</p>" in r_old.json()["html"]

                # 非Markdown / 越界路径 / 超限 / 非法 UTF-8
                assert (await client.get(f"/api/share/{dir_tok}/text?key=docs/other.txt")).status_code == 400
                assert (await client.get(f"/api/share/{dir_tok}/text")).status_code == 400
                assert (
                    await client.get(f"/api/share/{dir_tok}/text?key=../outside/x.md")
                ).status_code == 400
                assert (await client.get(f"/api/share/{dir_tok}/text?key=docs/big.md")).status_code == 413
                assert (await client.get(f"/api/share/{dir_tok}/text?key=docs/bad.md")).status_code == 400

                # 无效分享令牌
                assert (await client.get("/api/share/share_bad_secretxx/text?key=docs/README.md")).status_code == 401

                # 预览计入下载配额并留审计
                logs = store.query_audit_logs(limit=10, action="share_download")
                assert any(
                    l.detail == "mode=md_preview" and l.target_path == "proj/docs/README.md"
                    for l in logs
                )
    finally:
        store.close()


# ---------------- Web 集成：渲染失败不消耗下载次数 ----------------


@pytest.mark.asyncio
async def test_share_text_render_failure_returns_500_without_consuming(tmp_path: Path, monkeypatch):
    _app, _cfg, store, fake = _build_test_app(tmp_path)
    try:
        fake.seed("proj/docs/README.md", b"# Hi\n", content_type="text/markdown")
        dir_tok, _ = store.create_grant(
            kind=KIND_SHARE, directory="proj", ttl=timedelta(hours=1), max_downloads=1
        )

        async with _app.router.lifespan_context(_app):
            transport = httpx.ASGITransport(app=_app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                def _boom(_text: str) -> str:
                    raise RuntimeError("boom")

                monkeypatch.setattr(rdos_web, "render_markdown", _boom)
                r_err = await client.get(f"/api/share/{dir_tok}/text?key=docs/README.md")
                assert r_err.status_code == 500
                assert "渲染失败" in r_err.json()["error"]

                # 渲染失败未扣减次数：恢复后 max_downloads=1 仍可成功预览一次
                monkeypatch.setattr(rdos_web, "render_markdown", render_markdown)
                r_ok = await client.get(f"/api/share/{dir_tok}/text?key=docs/README.md")
                assert r_ok.status_code == 200
                assert "<h1>Hi</h1>" in r_ok.json()["html"]

                # 这次成功预览才消耗掉唯一名额
                r_gone = await client.get(f"/api/share/{dir_tok}/text?key=docs/README.md")
                assert r_gone.status_code == 410
    finally:
        store.close()


# ---------------- Web 集成：工作区 Markdown 预览字段 ----------------


@pytest.mark.asyncio
async def test_space_markdown_list_and_text_html(tmp_path: Path):
    _app, _cfg, store, fake = _build_test_app(tmp_path)
    try:
        fake.seed("team/docs/README.md", MD_DOC.encode("utf-8"), content_type="text/markdown")
        fake.seed("team/docs/NOTES.MD", "# 笔记".encode("utf-8"), content_type="application/octet-stream")
        fake.seed("team/docs/empty.md", b"", content_type="text/markdown")
        fake.seed("team/docs/big.md", b"x" * 600_000, content_type="text/markdown")
        fake.seed("outside/x.md", b"OUTSIDE", content_type="text/markdown")
        plain_key, _ = store.create_space_key(directory="team", ttl=timedelta(hours=1))

        async with _app.router.lifespan_context(_app):
            transport = httpx.ASGITransport(app=_app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test", follow_redirects=False) as client:
                r_auth = await client.post("/api/space/auth", json={"key": plain_key})
                assert r_auth.status_code == 200

                r_list = await client.get("/api/space/list", params={"path": "docs"})
                assert r_list.status_code == 200
                by_name = {e["name"]: e for e in r_list.json()["entries"]}
                assert by_name["README.md"]["preview_kind"] == "markdown"
                assert by_name["NOTES.MD"]["preview_kind"] == "markdown"
                assert by_name["big.md"]["preview_kind"] == "markdown"

                r_text = await client.get("/api/space/text", params={"key": "docs/README.md"})
                assert r_text.status_code == 200
                j = r_text.json()
                assert j["content"] == MD_DOC
                assert "<h1>项目说明</h1>" in j["html"]

                r_notes = await client.get("/api/space/text", params={"key": "docs/NOTES.MD"})
                assert r_notes.status_code == 200
                assert "<h1>笔记</h1>" in r_notes.json()["html"]

                # 空文档：html 为空串但字段存在（与渲染结果缺失区分）
                r_empty = await client.get("/api/space/text", params={"key": "docs/empty.md"})
                assert r_empty.status_code == 200
                assert r_empty.json()["content"] == ""
                assert r_empty.json().get("html") == ""

                # 超限与越界
                assert (await client.get("/api/space/text", params={"key": "docs/big.md"})).status_code == 413
                assert (
                    await client.get("/api/space/text", params={"key": "../outside/x.md"})
                ).status_code == 400

                # 未登录不可访问
                async with httpx.AsyncClient(transport=transport, base_url="http://test") as anon:
                    assert (await anon.get("/api/space/text", params={"key": "docs/README.md"})).status_code == 401
    finally:
        store.close()
