"""路径规范化、作用域校验与 Content-Disposition / 预览安全工具。"""

from __future__ import annotations

import mimetypes
import os
from urllib.parse import quote

MAX_PATH_LEN = 900


class BadPathError(ValueError):
    """用户提供的路径不合法或试图越界。"""


def _has_control_chars(s: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in s)


def _validate_segments(p: str) -> str:
    if len(p) > MAX_PATH_LEN or _has_control_chars(p):
        raise BadPathError("invalid path")
    segs = p.split("/")
    for seg in segs:
        if seg in ("", ".", ".."):
            raise BadPathError("invalid path")
        if "?" in seg or "#" in seg:
            raise BadPathError("invalid path")
        if seg.startswith(" ") or seg.endswith(" "):
            raise BadPathError("invalid path")
    return "/".join(segs)


def clean_dir_path(p: str) -> str:
    """规范化目录路径（允许空串、'/'、'.' 表示根，也容错末尾单个 '/'）。"""
    if p is None:
        return ""
    p = p.strip().replace("\\", "/")
    if p in ("", "/", "."):
        return ""
    # 拒绝绝对路径（如 /etc/passwd），但允许尾部目录斜杠（如 dataset/）
    if p.startswith("/"):
        raise BadPathError("invalid path")
    if p.endswith("/") and not p.endswith("//"):
        p = p[:-1]
    if not p:
        return ""
    return _validate_segments(p)


def clean_file_path(p: str) -> str:
    """规范化文件路径（不能为空，不能以 '/' 开头或结尾）。"""
    if not p:
        raise BadPathError("invalid path")
    p = p.strip().replace("\\", "/")
    if p in ("", "/", ".") or p.startswith("/") or p.endswith("/"):
        raise BadPathError("invalid path")
    return _validate_segments(p)


def join_file_path(directory: str, filename: str) -> str:
    """拼接已清洗目录与相对文件名，保证文件名无法逃逸目录。"""
    clean_dir = clean_dir_path(directory)
    clean_name = clean_file_path(filename)
    combined = f"{clean_dir}/{clean_name}" if clean_dir else clean_name
    return clean_file_path(combined)


def join_dir_path(base_dir: str, sub_dir: str) -> str:
    """拼接基础目录与子目录，保证子目录无法逃逸基础目录。"""
    clean_base = clean_dir_path(base_dir)
    clean_sub = clean_dir_path(sub_dir)
    if not clean_base:
        return clean_sub
    if not clean_sub:
        return clean_base
    return clean_dir_path(f"{clean_base}/{clean_sub}")


def key_within(scope: str, key: str) -> bool:
    """判断对象 key 是否严格位于授权目录 scope 内部（绝不允许同名外部文件越权）。"""
    if not key:
        return False
    if not scope:
        return True
    return key.startswith(scope + "/")


def path_allowed(scope: str, dir_path: str) -> bool:
    """判断目录路径是否位于授权目录 scope 内（等于或为其子目录）。"""
    if not scope:
        return True
    return dir_path == scope or dir_path.startswith(scope + "/")


def ensure_slash(p: str) -> str:
    if not p or p.endswith("/"):
        return p
    return p + "/"


def trim_root(root: str, key: str) -> str:
    if root and key.startswith(root):
        return key[len(root) :]
    return key


def base_name(p: str) -> str:
    idx = p.rfind("/")
    return p[idx + 1 :] if idx >= 0 else p


def dir_name(p: str) -> str:
    idx = p.rfind("/")
    return p[:idx] if idx >= 0 else ""


def human_size(n: int) -> str:
    if n < 0:
        return "-"
    if n < 1024:
        return f"{n} B"
    val = float(n)
    for unit in ("KiB", "MiB", "GiB", "TiB"):
        val /= 1024.0
        if val < 1024.0:
            return f"{val:.1f} {unit}"
    return f"{val / 1024.0:.1f} PiB"


def sanitize_download_filename(name: str) -> str:
    """剥离路径分隔符与控制字符，防止 Content-Disposition 文件名注入。"""
    cleaned = name.replace("\\", "/").split("/")[-1].strip()
    cleaned = "".join("_" if (ord(ch) < 0x20 or ord(ch) == 0x7F) else ch for ch in cleaned)
    if cleaned in ("", ".", ".."):
        return "download"
    return cleaned


def _ascii_fallback_name(name: str) -> str:
    out: list[str] = []
    for ch in name:
        code = ord(ch)
        if code < 0x20 or code > 0x7E or ch in ('"', "\\", "/", ";"):
            out.append("_")
        else:
            out.append(ch)
    return "".join(out) or "download"


def rfc5987_encode(name: str) -> str:
    """严格按 RFC 5987 attr-char 编码文件名（转义单引号、括号、星号、斜杠与非 ASCII）。"""
    # RFC 5987 attr-char = ALPHA / DIGIT / "!" / "#" / "$" / "&" / "+" / "-" / "." / "^" / "_" / "`" / "|" / "~"
    return quote(name, safe="!#$&+-.^_`|~", encoding="utf-8")


def content_disposition(name: str, disposition: str) -> str:
    safe_name = sanitize_download_filename(name)
    disp = "attachment" if disposition != "inline" else "inline"
    return f'{disp}; filename="{_ascii_fallback_name(safe_name)}"; filename*=UTF-8\'\'{rfc5987_encode(safe_name)}'


# 安全内联预览白名单（明确排除 html/svg/xml/js 等可触发同域 XSS 的活跃文档类型）
_UNSAFE_INLINE_EXTS = frozenset(
    {
        ".html",
        ".htm",
        ".xhtml",
        ".shtml",
        ".svg",
        ".svgz",
        ".xml",
        ".xsl",
        ".xslt",
        ".js",
        ".mjs",
        ".cjs",
        ".swf",
        ".mhtml",
        ".mht",
    }
)

_SAFE_INLINE_MIME_PREFIXES = (
    "text/plain",
    "text/markdown",
    "text/csv",
    "application/json",
    "application/pdf",
    "video/",
    "audio/",
)

_SAFE_INLINE_IMAGE_MIMES = frozenset(
    {
        "image/png",
        "image/jpeg",
        "image/gif",
        "image/webp",
        "image/avif",
        "image/bmp",
        "image/x-icon",
        "image/vnd.microsoft.icon",
    }
)


def is_safe_inline_preview(filename: str, content_type: str = "") -> bool:
    """判断文件是否允许 inline 预览；活跃脚本/HTML/SVG 强制退回 attachment 下载。"""
    return preview_kind(filename, content_type) != "none"


_MARKDOWN_EXTS = frozenset({".md", ".markdown"})
# 这些存储 MIME 视为 Markdown 文本：空/未知、显式 octet-stream 与常见文本类型
_MARKDOWN_MIMES = frozenset({"", "application/octet-stream", "text/markdown", "text/plain", "text/x-markdown"})

_TEXT_PREVIEW_EXTS = frozenset(
    {
        ".txt",
        ".md",
        ".markdown",
        ".json",
        ".jsonl",
        ".yaml",
        ".yml",
        ".toml",
        ".ini",
        ".cfg",
        ".conf",
        ".env",
        ".csv",
        ".tsv",
        ".log",
        ".py",
        ".go",
        ".rs",
        ".ts",
        ".tsx",
        ".jsx",
        ".c",
        ".cc",
        ".cpp",
        ".h",
        ".java",
        ".kt",
        ".swift",
        ".sh",
        ".zsh",
        ".bash",
        ".sql",
        ".css",
    }
)


def preview_kind(filename: str, content_type: str = "") -> str:
    """返回安全预览类别：image | video | audio | pdf | text | markdown | none（HTML/SVG/JS/XML 一律返回 none）。"""
    _, ext = os.path.splitext(filename.lower())
    if ext in _UNSAFE_INLINE_EXTS:
        return "none"

    mime = (content_type or "").split(";", 1)[0].strip().lower()
    # .md/.markdown（大小写不限）：空 MIME 与显式 octet-stream 直接按扩展名判定，避免受平台 mimetypes 注册表影响
    if ext in _MARKDOWN_EXTS and mime in _MARKDOWN_MIMES:
        return "markdown"

    if not mime or mime == "application/octet-stream":
        guessed, _ = mimetypes.guess_type(filename)
        mime = (guessed or "").lower()

    if "html" in mime or "svg" in mime or "javascript" in mime or "xml" in mime:
        return "none"
    if mime in _SAFE_INLINE_IMAGE_MIMES:
        return "image"
    if mime.startswith("video/"):
        return "video"
    if mime.startswith("audio/"):
        return "audio"
    if mime == "application/pdf":
        return "pdf"
    if mime.startswith("text/plain") or mime.startswith("text/markdown") or mime.startswith("text/csv") or mime == "application/json":
        return "text"
    if ext in _TEXT_PREVIEW_EXTS and not mime:
        return "text"
    return "none"
