"""服务端 Markdown 安全渲染：供 Web 预览弹层使用（分享页与工作区共用同一实例）。

基于 markdown-it-py（CommonMark + 表格/删除线扩展）：
- html=False：原始 HTML 一律转义为可见文本，绝不透传执行；
- 沿用渲染器内置的链接安全校验（javascript:、vbscript:、data:text 等不产出 href）。
"""

from __future__ import annotations

from markdown_it import MarkdownIt

_MD = MarkdownIt("commonmark", {"html": False}).enable(["table", "strikethrough"])


def render_markdown(text: str) -> str:
    """把不受信的 Markdown 源文本渲染为可直接放入弹层的 HTML 片段。"""
    return _MD.render(text)
