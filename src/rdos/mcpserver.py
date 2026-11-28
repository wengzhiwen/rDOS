"""MCP Streamable HTTP 服务层（基于官方 mcp Python SDK v2）。

提供双权限隔离的 MCP Server：
- PowerUser（主 API Key）：全部 24 个工具（读写、整理、批量外发、三级授权、投放页、审计日志）
- Uploader（受限上传 Key）：仅 10 个受限工具（授权目录内浏览、内联小文件读写、分片上传与续传）

全部工具声明标准 ToolAnnotations（readOnlyHint / destructiveHint / idempotentHint），
并兼容 TextContent + StructuredContent 双消费模式。
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Any

import anyio
import mcp.types as types
from mcp.server.lowlevel import Server

from . import __version__
from .auth import ROLE_POWER, AuthInfo, current_auth
from .paths import human_size
from .service import PlanUploadArgs, Service, ServiceError
from .store import KIND_DROP, KIND_SHARE, KIND_SPACE

POWER_INSTRUCTIONS = """rdos 文件暂存交换服务 (poweruser)。

所有文件存于对象存储 (TOS/S3)，大文件上传/下载流量直连对象存储，不经本服务器中转。
常用流程：
- 手机/电脑跨端双向快传（Send Anywhere 模式）：create_share_key 生成 6 位短读写码（或自定义短码），用户在 Web GUI 首页输入即可在指定目录任意上传/下载/发文字/管理文件
- 大文件上传：request_upload 获取直传/分片计划（>5GiB 自动分片；合并时 complete_upload 支持省略 etags 自动拉取校验）
- 小文件（≤512KiB 配置/脚本/JSON）：可直接用 write_text_file / read_text_file，无需 curl
- 断点续传：resume_upload 一步查看进度并获取缺失分片 URL
- 外发给他人只读下载：create_share_link（支持目录或单文件、提取码、限次下载、随时吊销）或 get_download_url
- 收取他人文件：create_share_key（读写空间码）、create_drop_link（只写盲投页）或 create_upload_key（给对方 Agent 使用）"""

UPLOADER_INSTRUCTIONS = """rdos 文件暂存交换服务 (受限上传模式)。

你持有一个受限上传 key，所有路径均严格相对于授权目录根（传 "" 表示授权目录本身）。
常用流程：
- request_upload 获取直传/分片计划（>5GiB 自动分片；合并时 complete_upload 可省略 etags 由服务端自动校验）
- resume_upload 在中断后一步获取已传进度与缺失分片 URL
- write_text_file / read_text_file 可直接读写 ≤512KiB 的小文本文件
- list_files / stat_file 查看授权目录内已有文件"""


def _fmt_time(dt: datetime | None) -> str:
    if dt is None:
        return "-"
    return dt.astimezone().strftime("%Y-%m-%d %H:%M")


def _cell(s: str) -> str:
    return (s or "").replace("|", r"\|").replace("\n", " ")


def _ann(
    title: str,
    *,
    read_only: bool = False,
    destructive: bool = False,
    idempotent: bool = False,
    open_world: bool = True,
) -> types.ToolAnnotations:
    return types.ToolAnnotations(
        title=title,
        read_only_hint=read_only,
        destructive_hint=destructive,
        idempotent_hint=idempotent,
        open_world_hint=open_world,
    )


def _ok(text: str, structured: dict[str, Any]) -> types.CallToolResult:
    return types.CallToolResult(
        content=[types.TextContent(type="text", text=text)],
        structured_content=structured,
        is_error=False,
    )


def _err(message: str) -> types.CallToolResult:
    return types.CallToolResult(
        content=[types.TextContent(type="text", text=f"错误: {message}")],
        is_error=True,
    )


@dataclass(frozen=True)
class _ToolSpec:
    tool: types.Tool
    handler: Callable[[AuthInfo, dict[str, Any]], tuple[str, dict[str, Any]]]
    power_only: bool = False


def _req_str(args: dict[str, Any], key: str) -> str:
    val = args.get(key)
    if not isinstance(val, str) or not val.strip():
        raise ServiceError(f"缺少必填参数: {key}")
    return val


def _opt_str(args: dict[str, Any], key: str, default: str = "") -> str:
    val = args.get(key)
    return val if isinstance(val, str) else default


def _opt_int(args: dict[str, Any], key: str, default: int = 0) -> int:
    val = args.get(key)
    if val is None:
        return default
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ServiceError(f"参数 {key} 必须为整数")
    return int(val)


def _opt_bool(args: dict[str, Any], key: str, default: bool = False) -> bool:
    val = args.get(key)
    if val is None:
        return default
    if not isinstance(val, bool):
        raise ServiceError(f"参数 {key} 必须为布尔值")
    return val


def _build_registry(svc: Service) -> list[_ToolSpec]:
    specs: list[_ToolSpec] = []

    def register(
        *,
        name: str,
        description: str,
        schema: dict[str, Any],
        annotations: types.ToolAnnotations,
        handler: Callable[[AuthInfo, dict[str, Any]], tuple[str, dict[str, Any]]],
        power_only: bool = False,
    ) -> None:
        specs.append(
            _ToolSpec(
                tool=types.Tool(
                    name=name,
                    description=description,
                    input_schema=schema,
                    annotations=annotations,
                ),
                handler=handler,
                power_only=power_only,
            )
        )

    # ==================== Shared Tools (PowerUser + Uploader) ====================

    def h_list_files(auth: AuthInfo, a: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        res = svc.list_files(
            auth,
            _opt_str(a, "path", ""),
            recursive=_opt_bool(a, "recursive", False),
            max_keys=_opt_int(a, "max_entries", 200),
            cont_token=_opt_str(a, "continuation", ""),
            query=_opt_str(a, "query", ""),
        )
        header_path = res.path if res.path else "(根目录)"
        lines = [f"目录 {header_path} ({len(res.entries)} 项)"]
        if not res.entries:
            lines.append("（空目录）")
        else:
            lines.append("")
            lines.append("| 名称 | 类型 | 大小 | 修改时间 |")
            lines.append("|---|---|---|---|")
            for e in res.entries:
                if e.is_dir:
                    lines.append(f"| {_cell(e.name)}/ | 目录 | - | - |")
                else:
                    lines.append(f"| {_cell(e.name)} | 文件 | {human_size(e.size)} | {_fmt_time(e.mtime)} |")
        if res.truncated:
            lines.append(f'\n（结果已截断；传 continuation="{res.next_token}" 获取下一页）')
        structured = {
            "path": res.path,
            "entries": [
                {
                    "name": e.name,
                    "path": e.path,
                    "is_dir": e.is_dir,
                    "size": e.size,
                    "mtime": e.mtime.isoformat() if e.mtime else None,
                }
                for e in res.entries
            ],
            "truncated": res.truncated,
            "next_token": res.next_token,
        }
        return "\n".join(lines), structured

    register(
        name="list_files",
        description="列出目录内容（支持递归、翻页与名称关键词过滤）。",
        schema={
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "目录路径（空串或 / 表示根，允许末尾 /）"},
                "recursive": {"type": "boolean", "description": "是否递归列出子目录全部文件"},
                "max_entries": {"type": "integer", "description": "单次返回条数上限 1~1000，默认 200"},
                "continuation": {"type": "string", "description": "翻页令牌，传上次结果的 next_token"},
                "query": {"type": "string", "description": "可选，按文件名/路径子串不区分大小写过滤"},
            },
        },
        annotations=_ann("列出目录文件", read_only=True, idempotent=True),
        handler=h_list_files,
    )

    def h_stat_file(auth: AuthInfo, a: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        fi = svc.stat_file(auth, _req_str(a, "path"))
        sha_line = f"\nSHA-256: {fi.sha256}" if fi.sha256 else ""
        text = (
            f"{fi.path}\n"
            f"大小: {human_size(fi.size)} ({fi.size} 字节)\n"
            f"ETag: {fi.etag}\n"
            f"Content-Type: {fi.content_type}\n"
            f"修改时间: {_fmt_time(fi.mtime)}{sha_line}"
        )
        return text, {
            "file": {
                "path": fi.path,
                "size": fi.size,
                "etag": fi.etag,
                "content_type": fi.content_type,
                "mtime": fi.mtime.isoformat() if fi.mtime else None,
                "sha256": fi.sha256,
            }
        }

    register(
        name="stat_file",
        description="查看单个文件的大小、ETag、SHA-256（若有）、Content-Type 与修改时间。",
        schema={
            "type": "object",
            "properties": {"path": {"type": "string", "description": "文件路径"}},
            "required": ["path"],
        },
        annotations=_ann("查看文件元信息", read_only=True, idempotent=True),
        handler=h_stat_file,
    )

    def h_read_text_file(auth: AuthInfo, a: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        max_b = _opt_int(a, "max_bytes", 0) or None
        content, fi = svc.read_text_file(auth, _req_str(a, "path"), max_bytes=max_b)
        text = f"文件: {fi.path} ({human_size(fi.size)})\n---\n{content}"
        return text, {
            "path": fi.path,
            "size": fi.size,
            "content_type": fi.content_type,
            "sha256": fi.sha256,
            "content": content,
        }

    register(
        name="read_text_file",
        description="直接读取小体积 UTF-8 文本文件（默认 ≤512KiB，适合配置/JSON/日志/脚本，免 curl）。",
        schema={
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "文件路径"},
                "max_bytes": {"type": "integer", "description": "可选，自定义读取字节上限"},
            },
            "required": ["path"],
        },
        annotations=_ann("读取小文本文件", read_only=True, idempotent=True),
        handler=h_read_text_file,
    )

    def h_write_text_file(auth: AuthInfo, a: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        raw_content = a.get("content")
        if not isinstance(raw_content, str):
            raise ServiceError("缺少必填参数: content")
        fi = svc.write_text_file(
            auth,
            _opt_str(a, "directory", ""),
            _req_str(a, "filename"),
            raw_content,
            content_type=_opt_str(a, "content_type", "text/plain; charset=utf-8"),
            allow_overwrite=_opt_bool(a, "allow_overwrite", False),
            retain_days=_opt_int(a, "retain_days", 0),
        )
        text = f"写入完成: {fi.path} ({human_size(fi.size)}, SHA-256: {fi.sha256})"
        return text, {
            "file": {
                "path": fi.path,
                "size": fi.size,
                "etag": fi.etag,
                "content_type": fi.content_type,
                "sha256": fi.sha256,
            }
        }

    register(
        name="write_text_file",
        description="直接写入小体积 UTF-8 文本文件（默认 ≤512KiB，免 curl，自动记录 SHA-256）。",
        schema={
            "type": "object",
            "properties": {
                "directory": {"type": "string", "description": "目标目录（空为根）"},
                "filename": {"type": "string", "description": "文件名，可含子目录"},
                "content": {"type": "string", "description": "UTF-8 文本内容"},
                "content_type": {"type": "string", "description": "可选 Content-Type，默认 text/plain; charset=utf-8"},
                "allow_overwrite": {"type": "boolean", "description": "目标已存在时允许覆盖，默认 false"},
                "retain_days": {"type": "integer", "description": "可选，N 天后自动过期删除 (0 表示永不过期)"},
            },
            "required": ["filename", "content"],
        },
        annotations=_ann("写入小文本文件", idempotent=False),
        handler=h_write_text_file,
    )

    def h_create_directory(auth: AuthInfo, a: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        created = svc.create_directory(auth, _req_str(a, "path"))
        return f"目录已创建: {created}/", {"ok": True, "path": created}

    register(
        name="create_directory",
        description="在对象存储中创建空目录占位符。",
        schema={
            "type": "object",
            "properties": {"path": {"type": "string", "description": "要创建的目录路径"}},
            "required": ["path"],
        },
        annotations=_ann("创建目录", idempotent=True),
        handler=h_create_directory,
    )

    def h_request_upload(auth: AuthInfo, a: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        plan = svc.plan_upload(
            auth,
            PlanUploadArgs(
                directory=_opt_str(a, "directory", ""),
                filename=_req_str(a, "filename"),
                size_bytes=_opt_int(a, "size_bytes", 0),
                expires_minutes=_opt_int(a, "expires_minutes", 1440),
                part_size_mb=_opt_int(a, "part_size_mb", 0),
                content_type=_opt_str(a, "content_type", ""),
                allow_overwrite=_opt_bool(a, "allow_overwrite", False),
                sha256=_opt_str(a, "sha256", ""),
                retain_days=_opt_int(a, "retain_days", 0),
            ),
        )
        if plan.mode == "direct":
            text = (
                f"直传链接已生成 (路径: {plan.path}, 有效期至 {_fmt_time(plan.expires_at)}):\n\n"
                f"{plan.instructions}"
            )
        else:
            parts_block = ""
            if plan.part_urls and len(plan.part_urls) <= 50:
                lines = [f"分片 {i}: {u}" for i, u in enumerate(plan.part_urls, start=1)]
                parts_block = "\n\n分片直传链接：\n" + "\n".join(lines)
            elif plan.part_urls:
                parts_block = (
                    f"\n\n已签发全部 {len(plan.part_urls)} 个分片链接（见 structuredContent.part_urls，"
                    f"亦可按批调用 get_part_upload_urls 获取文本列表）。"
                )
            text = (
                f"分片上传已创建 upload_id={plan.upload_id}, 路径={plan.path}, "
                f"{plan.part_count} 片 × {human_size(plan.part_size)} (有效期至 {_fmt_time(plan.expires_at)})\n\n"
                f"{plan.instructions}{parts_block}"
            )
        structured = {
            "mode": plan.mode,
            "path": plan.path,
            "url": plan.url,
            "upload_id": plan.upload_id,
            "part_size_bytes": plan.part_size,
            "part_count": plan.part_count,
            "part_urls": plan.part_urls,
            "required_headers": plan.required_headers,
            "expires_at": plan.expires_at.isoformat(),
            "instructions": plan.instructions,
        }
        return text, structured

    register(
        name="request_upload",
        description="获取直传上传计划：≤5GiB 走单链接 PUT 直传；>5GiB 自动规划分片（默认 64MiB/片）。分片传完后调用 complete_upload 合并。",
        schema={
            "type": "object",
            "properties": {
                "directory": {"type": "string", "description": "目标目录（空为授权根）"},
                "filename": {"type": "string", "description": "文件名，可含子目录"},
                "size_bytes": {"type": "integer", "description": "文件字节数；≤5GiB 且无大小限制时可省略，否则必填"},
                "expires_minutes": {"type": "integer", "description": "链接有效期（分钟），默认 1440，最长 10080"},
                "part_size_mb": {"type": "integer", "description": "可选，强制指定分片大小 (MiB，5~5120)"},
                "content_type": {"type": "string", "description": "可选，对象 Content-Type"},
                "allow_overwrite": {"type": "boolean", "description": "目标已存在时允许覆盖，默认 false"},
                "sha256": {"type": "string", "description": "可选，文件 64 位 SHA-256 校验值，将写入对象元数据"},
                "retain_days": {"type": "integer", "description": "可选，N 天后自动清理 (0=永不过期，最长 365)"},
            },
            "required": ["filename"],
        },
        annotations=_ann("获取上传计划", idempotent=False),
        handler=h_request_upload,
    )

    def h_resume_upload(auth: AuthInfo, a: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        rp = svc.resume_upload(
            auth,
            _opt_str(a, "directory", ""),
            _req_str(a, "filename"),
            _req_str(a, "upload_id"),
            batch_size=_opt_int(a, "batch_size", 50),
            expires_minutes=_opt_int(a, "expires_minutes", 360),
        )
        lines = [
            f"续传进度: {rp.path} (upload_id={rp.upload_id})",
            f"已上传 {len(rp.uploaded_parts)} 片 / 预期 {rp.expected_parts or '?'} 片，缺失 {len(rp.missing_part_numbers)} 片。",
        ]
        if rp.ready_to_complete:
            lines.append("所有分片已齐备，可直接调用 complete_upload（可省略 etags）完成合并。")
        elif rp.next_batch_urls:
            lines.append(f"\n本批补传链接 ({len(rp.next_batch_urls)} 片)：")
            for p in rp.next_batch_urls:
                lines.append(f"分片 {p.part}: {p.url}")
        structured = {
            "path": rp.path,
            "upload_id": rp.upload_id,
            "expected_parts": rp.expected_parts,
            "part_size_bytes": rp.part_size,
            "uploaded_count": len(rp.uploaded_parts),
            "missing_part_numbers": rp.missing_part_numbers,
            "next_batch_urls": [{"part": p.part, "url": p.url} for p in rp.next_batch_urls],
            "ready_to_complete": rp.ready_to_complete,
        }
        return "\n".join(lines), structured

    register(
        name="resume_upload",
        description="一站式断点续传：自动对比已传分片与总分片数，一步返回进度及下一批缺失分片的预签名直传 URL。",
        schema={
            "type": "object",
            "properties": {
                "directory": {"type": "string", "description": "目标目录"},
                "filename": {"type": "string", "description": "文件名"},
                "upload_id": {"type": "string", "description": "request_upload 返回的 upload_id"},
                "batch_size": {"type": "integer", "description": "本批签发缺失分片数量，默认 50，上限 200"},
                "expires_minutes": {"type": "integer", "description": "链接有效期（分钟），默认 360"},
            },
            "required": ["filename", "upload_id"],
        },
        annotations=_ann("分片断点续传", read_only=True, idempotent=True),
        handler=h_resume_upload,
    )

    def h_get_part_urls(auth: AuthInfo, a: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        raw_nums = a.get("part_numbers")
        if not isinstance(raw_nums, list) or not all(isinstance(x, int) and not isinstance(x, bool) for x in raw_nums):
            raise ServiceError("part_numbers 必须为整数数组")
        parts = svc.get_part_urls(
            auth,
            _opt_str(a, "directory", ""),
            _req_str(a, "filename"),
            _req_str(a, "upload_id"),
            raw_nums,
            expires_minutes=_opt_int(a, "expires_minutes", 360),
        )
        text = "\n".join(f"分片 {p.part}: {p.url}" for p in parts)
        return text, {
            "upload_id": _req_str(a, "upload_id"),
            "parts": [{"part": p.part, "url": p.url} for p in parts],
        }

    register(
        name="get_part_upload_urls",
        description="按指定分片号列表批量获取上传直链（每批 ≤200 个）。",
        schema={
            "type": "object",
            "properties": {
                "directory": {"type": "string", "description": "目标目录"},
                "filename": {"type": "string", "description": "文件名"},
                "upload_id": {"type": "string", "description": "upload_id"},
                "part_numbers": {"type": "array", "items": {"type": "integer"}, "description": "分片号列表，如 [1,2,3]"},
                "expires_minutes": {"type": "integer", "description": "链接有效期（分钟），默认 360"},
            },
            "required": ["filename", "upload_id", "part_numbers"],
        },
        annotations=_ann("获取分片上传链接", read_only=True, idempotent=True),
        handler=h_get_part_urls,
    )

    def h_complete_upload(auth: AuthInfo, a: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        raw_etags = a.get("etags")
        etags: list[str] | None = None
        if raw_etags is not None:
            if not isinstance(raw_etags, list) or not all(isinstance(x, str) for x in raw_etags):
                raise ServiceError("etags 必须为字符串数组")
            etags = raw_etags
        fi = svc.complete_upload(
            auth,
            _opt_str(a, "directory", ""),
            _req_str(a, "filename"),
            _req_str(a, "upload_id"),
            etags,
        )
        text = f"上传完成: {fi.path} ({human_size(fi.size)}, ETag {fi.etag})"
        return text, {
            "file": {
                "path": fi.path,
                "size": fi.size,
                "etag": fi.etag,
                "content_type": fi.content_type,
                "sha256": fi.sha256,
            }
        }

    register(
        name="complete_upload",
        description="合并分片上传。etags 参数可省略（服务端自动从对象存储拉取并校验完整分片后合并），也可显式传入以二次核验。",
        schema={
            "type": "object",
            "properties": {
                "directory": {"type": "string", "description": "目标目录"},
                "filename": {"type": "string", "description": "文件名"},
                "upload_id": {"type": "string", "description": "upload_id"},
                "etags": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "可选，各分片 ETag 按顺序排列；省略时服务端自动拉取校验",
                },
            },
            "required": ["filename", "upload_id"],
        },
        annotations=_ann("合并分片上传", idempotent=False),
        handler=h_complete_upload,
    )

    def h_abort_upload(auth: AuthInfo, a: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        svc.abort_upload(auth, _opt_str(a, "directory", ""), _req_str(a, "filename"), _req_str(a, "upload_id"))
        return "已放弃并清理分片上传。", {"ok": True}

    register(
        name="abort_upload",
        description="放弃分片上传并清理已传分片（避免孤儿分片持续占用存储计费）。",
        schema={
            "type": "object",
            "properties": {
                "directory": {"type": "string", "description": "目标目录"},
                "filename": {"type": "string", "description": "文件名"},
                "upload_id": {"type": "string", "description": "upload_id"},
            },
            "required": ["filename", "upload_id"],
        },
        annotations=_ann("放弃分片上传", destructive=True, idempotent=True),
        handler=h_abort_upload,
    )

    def h_list_parts(auth: AuthInfo, a: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        parts = svc.list_parts(auth, _opt_str(a, "directory", ""), _req_str(a, "filename"), _req_str(a, "upload_id"))
        lines = [f"已上传 {len(parts)} 个分片：", "", "| 分片 | ETag | 大小 |", "|---|---|---|"]
        for p in parts:
            lines.append(f"| {p.number} | {_cell(p.etag)} | {human_size(p.size)} |")
        return "\n".join(lines), {
            "upload_id": _req_str(a, "upload_id"),
            "parts": [{"number": p.number, "etag": p.etag, "size": p.size} for p in parts],
        }

    register(
        name="list_parts",
        description="列出分片上传中已成功上传的分片（编号/ETag/大小）。",
        schema={
            "type": "object",
            "properties": {
                "directory": {"type": "string", "description": "目标目录"},
                "filename": {"type": "string", "description": "文件名"},
                "upload_id": {"type": "string", "description": "upload_id"},
            },
            "required": ["filename", "upload_id"],
        },
        annotations=_ann("查看已传分片", read_only=True, idempotent=True),
        handler=h_list_parts,
    )

    # ==================== PowerUser-Only Tools ====================

    def h_get_download_url(auth: AuthInfo, a: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        url, exp = svc.get_download_url(
            auth,
            _req_str(a, "path"),
            expires_minutes=_opt_int(a, "expires_minutes", 360),
            as_attachment=_opt_bool(a, "as_attachment", False),
            filename=_opt_str(a, "filename", ""),
        )
        return (
            f"下载链接 (有效期至 {_fmt_time(exp)}):\n{url}",
            {"url": url, "expires_at": exp.isoformat()},
        )

    register(
        name="get_download_url",
        description="生成单个文件的预签名下载直链（直连对象存储，不可吊销；如需可吊销/提取码/限次请用 create_share_link）。",
        schema={
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "文件路径"},
                "expires_minutes": {"type": "integer", "description": "有效期（分钟），默认 360，最长 10080"},
                "as_attachment": {"type": "boolean", "description": "true 时浏览器强制下载"},
                "filename": {"type": "string", "description": "可选，覆盖下载时的文件名"},
            },
            "required": ["path"],
        },
        annotations=_ann("生成预签名下载链接", read_only=True, idempotent=True),
        handler=h_get_download_url,
        power_only=True,
    )

    def h_batch_download_urls(auth: AuthInfo, a: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        raw_paths = a.get("paths")
        if not isinstance(raw_paths, list) or not all(isinstance(x, str) for x in raw_paths):
            raise ServiceError("paths 必须为字符串数组")
        items = svc.batch_download_urls(
            auth,
            raw_paths,
            expires_minutes=_opt_int(a, "expires_minutes", 360),
            as_attachment=_opt_bool(a, "as_attachment", True),
        )
        lines = [f"批量生成 {len(items)} 条下载链接："]
        for it in items:
            if it["ok"]:
                lines.append(f"- {it['path']}: {it['url']}")
            else:
                lines.append(f"- {it['path']}: 失败 ({it['error']})")
        return "\n".join(lines), {"items": items}

    register(
        name="batch_download_urls",
        description="批量生成多个文件的预签名下载直链（单次 1~100 个文件）。",
        schema={
            "type": "object",
            "properties": {
                "paths": {"type": "array", "items": {"type": "string"}, "description": "文件路径列表"},
                "expires_minutes": {"type": "integer", "description": "有效期（分钟），默认 360"},
                "as_attachment": {"type": "boolean", "description": "默认 true"},
            },
            "required": ["paths"],
        },
        annotations=_ann("批量生成下载链接", read_only=True, idempotent=True),
        handler=h_batch_download_urls,
        power_only=True,
    )

    def h_delete_file(auth: AuthInfo, a: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        path = _req_str(a, "path")
        svc.delete_file(auth, path)
        return f"已删除: {path}", {"ok": True, "path": path}

    register(
        name="delete_file",
        description="删除单个文件（不可逆）。",
        schema={
            "type": "object",
            "properties": {"path": {"type": "string", "description": "文件路径"}},
            "required": ["path"],
        },
        annotations=_ann("删除单个文件", destructive=True, idempotent=True),
        handler=h_delete_file,
        power_only=True,
    )

    def h_delete_tree(auth: AuthInfo, a: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        max_entries = _opt_int(a, "max_entries", 1000)
        norm_max = 1000 if max_entries <= 0 or max_entries > 10_000 else max_entries
        n = svc.delete_tree(
            auth,
            _req_str(a, "path"),
            max_items=norm_max,
            confirm=_opt_bool(a, "confirm", False),
        )
        msg = f"已删除 {n} 个对象。"
        if n >= norm_max:
            msg += " (达到本次上限，目录中可能仍有剩余，可再次调用)"
        return msg, {"deleted": n}

    register(
        name="delete_tree",
        description="删除指定目录及其所有子目录中的对象（不可逆，需 confirm=true）。",
        schema={
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "要清空的非空子目录路径"},
                "max_entries": {"type": "integer", "description": "单次最多删除对象数，默认 1000，上限 10000"},
                "confirm": {"type": "boolean", "description": "必须传 true 才会执行"},
            },
            "required": ["path"],
        },
        annotations=_ann("清空目录树", destructive=True, idempotent=False),
        handler=h_delete_tree,
        power_only=True,
    )

    def h_copy_file(auth: AuthInfo, a: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        src, dst = _req_str(a, "src"), _req_str(a, "dst")
        svc.copy_file(auth, src, dst, allow_overwrite=_opt_bool(a, "allow_overwrite", False))
        return f"复制完成: {src} -> {dst}", {"ok": True, "path": dst}

    register(
        name="copy_file",
        description="在桶内服务端复制文件（>5GiB 自动走分片复制，保留 Content-Type 与元数据）。",
        schema={
            "type": "object",
            "properties": {
                "src": {"type": "string", "description": "源文件路径"},
                "dst": {"type": "string", "description": "目标文件路径"},
                "allow_overwrite": {"type": "boolean", "description": "目标已存在时允许覆盖，默认 false"},
            },
            "required": ["src", "dst"],
        },
        annotations=_ann("服务端复制文件", idempotent=True),
        handler=h_copy_file,
        power_only=True,
    )

    def h_move_file(auth: AuthInfo, a: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        src, dst = _req_str(a, "src"), _req_str(a, "dst")
        svc.move_file(auth, src, dst, allow_overwrite=_opt_bool(a, "allow_overwrite", False))
        return f"移动完成: {src} -> {dst}", {"ok": True, "path": dst}

    register(
        name="move_file",
        description="移动/重命名文件（桶内服务端复制后删除源文件）。",
        schema={
            "type": "object",
            "properties": {
                "src": {"type": "string", "description": "源文件路径"},
                "dst": {"type": "string", "description": "目标文件路径"},
                "allow_overwrite": {"type": "boolean", "description": "目标已存在时允许覆盖，默认 false"},
            },
            "required": ["src", "dst"],
        },
        annotations=_ann("移动或重命名文件", destructive=True, idempotent=False),
        handler=h_move_file,
        power_only=True,
    )

    def h_list_pending(auth: AuthInfo, a: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        uploads = svc.list_pending_uploads(auth, _opt_str(a, "directory", ""))
        lines = [f"在途分片上传 {len(uploads)} 个：", "", "| 路径 | upload_id | 发起时间 | 来源 |", "|---|---|---|---|"]
        for u in uploads:
            lines.append(f"| {_cell(u.path)} | {_cell(u.upload_id)} | {_fmt_time(u.initiated)} | {_cell(u.grant_id or '-')} |")
        return "\n".join(lines), {
            "uploads": [
                {
                    "path": u.path,
                    "upload_id": u.upload_id,
                    "initiated": u.initiated.isoformat() if u.initiated else None,
                    "tracked": u.tracked,
                    "grant_id": u.grant_id,
                    "expires_at": u.expires_at.isoformat() if u.expires_at else None,
                }
                for u in uploads
            ]
        }

    register(
        name="list_pending_uploads",
        description="列出对象存储中在途（未合并/未放弃）的分片上传会话，便于清理孤儿分片。",
        schema={
            "type": "object",
            "properties": {"directory": {"type": "string", "description": "限定目录，空为全部"}},
        },
        annotations=_ann("查看在途分片上传", read_only=True, idempotent=True),
        handler=h_list_pending,
        power_only=True,
    )

    def h_create_upload_key(auth: AuthInfo, a: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        token, g = svc.create_upload_key(
            auth,
            _opt_str(a, "directory", ""),
            ttl_minutes=_opt_int(a, "ttl_minutes", 1440),
            max_size_mb=_opt_int(a, "max_size_mb", 0),
            max_total_mb=_opt_int(a, "max_total_mb", 0),
            max_files=_opt_int(a, "max_files", 0),
            note=_opt_str(a, "note", ""),
            allow_root=_opt_bool(a, "allow_root", False),
        )
        mcp_url = f"{svc.cfg.public_url}/mcp"
        text = (
            f"上传 key 已生成（仅显示一次，id={g.id}，有效期至 {_fmt_time(g.expires_at)}）：\n\n"
            f"    {token}\n\n"
            f"接入方式：\n"
            f'    claude mcp add --transport http rdos-upload {mcp_url} --header "Authorization: Bearer {token}"'
        )
        return text, {
            "id": g.id,
            "token": token,
            "mcp_url": mcp_url,
            "directory": g.directory,
            "expires_at": g.expires_at.isoformat(),
        }

    register(
        name="create_upload_key",
        description="为外部 Agent 生成受限上传 MCP key（限定目录、有效期、单文件/总量/文件数配额）。key 仅显示一次。",
        schema={
            "type": "object",
            "properties": {
                "directory": {"type": "string", "description": "允许上传的目录"},
                "ttl_minutes": {"type": "integer", "description": "有效期（分钟），默认 1440，最长 43200"},
                "max_size_mb": {"type": "integer", "description": "单文件大小上限 (MiB)，0 为不限"},
                "max_total_mb": {"type": "integer", "description": "该 key 累计上传总容量上限 (MiB)，0 为不限"},
                "max_files": {"type": "integer", "description": "该 key 最多上传文件数，0 为不限"},
                "note": {"type": "string", "description": "备注"},
                "allow_root": {"type": "boolean", "description": "当 directory 为空时必须显式传 true 才授权根目录"},
            },
        },
        annotations=_ann("创建受限上传 Key", idempotent=False),
        handler=h_create_upload_key,
        power_only=True,
    )

    def h_create_share_link(auth: AuthInfo, a: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        share_url, direct_url, g = svc.create_share_link(
            auth,
            directory=_opt_str(a, "directory", ""),
            file_path=_opt_str(a, "file_path", ""),
            ttl_minutes=_opt_int(a, "ttl_minutes", 1440),
            note=_opt_str(a, "note", ""),
            passcode=_opt_str(a, "passcode", ""),
            max_downloads=_opt_int(a, "max_downloads", 0),
            allow_root=_opt_bool(a, "allow_root", False),
        )
        lines = [f"分享链接已生成（仅显示一次，id={g.id}，有效期至 {_fmt_time(g.expires_at)}）：", "", f"    {share_url}"]
        if direct_url:
            lines.append(f"\n单文件直下短链（支持随时吊销）：\n    {direct_url}")
        if g.has_passcode:
            lines.append("\n已启用提取码保护。")
        if g.max_downloads > 0:
            lines.append(f"下载次数上限: {g.max_downloads} 次。")
        return "\n".join(lines), {
            "id": g.id,
            "url": share_url,
            "direct_url": direct_url,
            "directory": g.directory,
            "target_file": g.target_file,
            "has_passcode": g.has_passcode,
            "max_downloads": g.max_downloads,
            "expires_at": g.expires_at.isoformat(),
        }

    register(
        name="create_share_link",
        description="生成 Web 分享链接：支持目录浏览下载或单文件可吊销分享，可选提取码与最大下载次数。链接仅显示一次。",
        schema={
            "type": "object",
            "properties": {
                "directory": {"type": "string", "description": "要分享的目录（与 file_path 二选一）"},
                "file_path": {"type": "string", "description": "要分享的单个文件路径（与 directory 二选一）"},
                "ttl_minutes": {"type": "integer", "description": "有效期（分钟），默认 1440，最长 43200"},
                "passcode": {"type": "string", "description": "可选，提取码（4~64 字符）"},
                "max_downloads": {"type": "integer", "description": "可选，最大下载次数（如 1 表示阅后即焚）"},
                "note": {"type": "string", "description": "备注"},
                "allow_root": {"type": "boolean", "description": "分享整个根目录时须显式传 true"},
            },
        },
        annotations=_ann("创建 Web 分享链接", idempotent=False),
        handler=h_create_share_link,
        power_only=True,
    )

    def h_create_drop_link(auth: AuthInfo, a: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        drop_url, g = svc.create_drop_link(
            auth,
            _opt_str(a, "directory", ""),
            ttl_minutes=_opt_int(a, "ttl_minutes", 1440),
            max_size_mb=_opt_int(a, "max_size_mb", 0),
            max_total_mb=_opt_int(a, "max_total_mb", 0),
            max_files=_opt_int(a, "max_files", 0),
            passcode=_opt_str(a, "passcode", ""),
            blind=_opt_bool(a, "blind", True),
            note=_opt_str(a, "note", ""),
            allow_root=_opt_bool(a, "allow_root", False),
        )
        mode_desc = "盲投收件箱（不可见他人文件）" if g.blind else "可见目录内已有文件"
        text = (
            f"Web 拖拽上传投放链接已生成（仅显示一次，id={g.id}，{mode_desc}，有效期至 {_fmt_time(g.expires_at)}）：\n\n"
            f"    {drop_url}\n\n"
            f"提示：对方可直接用浏览器打开拖入文件上传（浏览器直传 TOS 需为桶配置允许当前域名的 PUT CORS 规则）。"
        )
        return text, {
            "id": g.id,
            "url": drop_url,
            "directory": g.directory,
            "blind": g.blind,
            "has_passcode": g.has_passcode,
            "expires_at": g.expires_at.isoformat(),
        }

    register(
        name="create_drop_link",
        description="生成浏览器 Web 上传投放页链接（/u/<token>）：无 MCP 客户端的人类也可拖拽上传文件到指定目录，支持盲投与提取码。",
        schema={
            "type": "object",
            "properties": {
                "directory": {"type": "string", "description": "接收上传的目录"},
                "ttl_minutes": {"type": "integer", "description": "有效期（分钟），默认 1440，最长 43200"},
                "max_size_mb": {"type": "integer", "description": "单文件上限 (MiB)，0 为不限"},
                "max_total_mb": {"type": "integer", "description": "总容量上限 (MiB)，0 为不限"},
                "max_files": {"type": "integer", "description": "最大文件数上限，0 为不限"},
                "passcode": {"type": "string", "description": "可选，提取码（4~64 字符）"},
                "blind": {"type": "boolean", "description": "盲投模式（默认 true，上传者不可查看目录已有文件）"},
                "note": {"type": "string", "description": "备注"},
                "allow_root": {"type": "boolean", "description": "投递根目录时须显式传 true"},
            },
        },
        annotations=_ann("创建 Web 投放上传链接", idempotent=False),
        handler=h_create_drop_link,
        power_only=True,
    )

    def h_create_share_key(auth: AuthInfo, a: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        plain_key, web_url, quick_url, g = svc.create_share_key(
            auth,
            _opt_str(a, "directory", ""),
            ttl_minutes=_opt_int(a, "ttl_minutes", 1440),
            custom_key=_opt_str(a, "custom_key", ""),
            max_size_mb=_opt_int(a, "max_size_mb", 0),
            max_total_mb=_opt_int(a, "max_total_mb", 0),
            max_files=_opt_int(a, "max_files", 0),
            note=_opt_str(a, "note", ""),
            allow_root=_opt_bool(a, "allow_root", False),
        )
        disp_key = f"{plain_key[:3]} {plain_key[3:]}" if len(plain_key) == 6 and plain_key.isdigit() else plain_key
        text = (
            f"Web 读写空间码 (share_key) 已生成（仅显示一次，id={g.id}，有效期至 {_fmt_time(g.expires_at)}）：\n\n"
            f"    Share Key:  {disp_key}   (原始值: {plain_key})\n"
            f"    Web 入口:   {web_url}\n"
            f"    直达快链:   {quick_url}\n\n"
            f"持有此短码的用户可在手机 (iOS/Android) 或电脑浏览器打开 {web_url} 输入短码，"
            f"在目录 /{g.directory} 及其子目录内任意上传、下载、快贴文字与管理文件。"
        )
        return text, {
            "id": g.id,
            "share_key": plain_key,
            "display_key": disp_key,
            "web_url": web_url,
            "quick_url": quick_url,
            "directory": g.directory,
            "expires_at": g.expires_at.isoformat(),
        }

    register(
        name="create_share_key",
        description="生成 Send Anywhere 风格的易输入短读写码（默认 6 位纯数字，支持自定义短码）：持有者可在手机/电脑 Web GUI 上任意读写指定目录及其子目录。",
        schema={
            "type": "object",
            "properties": {
                "directory": {"type": "string", "description": "授权读写的目录路径"},
                "ttl_minutes": {"type": "integer", "description": "有效时长（分钟），默认 1440 (24h)，最长 43200 (30天)"},
                "custom_key": {"type": "string", "description": "可选，自定义短码（4~24 位字母数字）；省略则自动生成 6 位数字码"},
                "max_size_mb": {"type": "integer", "description": "可选，单文件上传上限 (MiB)，0 为不限"},
                "max_total_mb": {"type": "integer", "description": "可选，累计上传总容量上限 (MiB)，0 为不限"},
                "max_files": {"type": "integer", "description": "可选，最大上传文件数，0 为不限"},
                "note": {"type": "string", "description": "备注"},
                "allow_root": {"type": "boolean", "description": "当 directory 为空（授权整桶读写）时须显式传 true"},
            },
        },
        annotations=_ann("创建短读写码 (Share Key)", idempotent=False),
        handler=h_create_share_key,
        power_only=True,
    )

    def h_list_grants(auth: AuthInfo, _a: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        grants = svc.list_grants(auth)
        lines = [
            f"共 {len(grants)} 项有效授权：",
            "",
            "| id | 类型 | 目标 | 限制 | 用量 | 到期 | 备注 |",
            "|---|---|---|---|---|---|---|",
        ]
        for g in grants:
            if g.kind == KIND_SHARE:
                kind_label = "只读分享"
            elif g.kind == KIND_DROP:
                kind_label = "Web盲投"
            elif g.kind == KIND_SPACE:
                kind_label = f"读写码({g.key_hint})" if g.key_hint else "读写码"
            else:
                kind_label = "上传key"
            target = g.target_file or ("/" + g.directory if g.directory else "/")
            limits: list[str] = []
            if g.max_size_mb:
                limits.append(f"≤{g.max_size_mb}MiB")
            if g.max_total_mb:
                limits.append(f"总≤{g.max_total_mb}MiB")
            if g.max_files:
                limits.append(f"≤{g.max_files}文件")
            if g.max_downloads:
                limits.append(f"≤{g.max_downloads}次下载")
            if g.has_passcode:
                limits.append("口令")
            if g.kind == KIND_SHARE:
                usage = f"下{g.download_count}"
            elif g.kind == KIND_SPACE:
                usage = f"传{g.upload_count}/下{g.download_count}"
            else:
                usage = f"传{g.upload_count}/{human_size(g.uploaded_bytes)}"
            lines.append(
                f"| {g.id} | {kind_label} | {_cell(target)} | {_cell(','.join(limits) or '-')} | "
                f"{usage} | {_fmt_time(g.expires_at)} | {_cell(g.note)} |"
            )
        return "\n".join(lines), {
            "grants": [
                {
                    "id": g.id,
                    "kind": g.kind,
                    "key_hint": g.key_hint,
                    "directory": g.directory,
                    "target_file": g.target_file,
                    "note": g.note,
                    "has_passcode": g.has_passcode,
                    "max_size_mb": g.max_size_mb,
                    "max_total_mb": g.max_total_mb,
                    "max_files": g.max_files,
                    "max_downloads": g.max_downloads,
                    "download_count": g.download_count,
                    "upload_count": g.upload_count,
                    "uploaded_bytes": g.uploaded_bytes,
                    "expires_at": g.expires_at.isoformat(),
                }
                for g in grants
            ]
        }

    register(
        name="list_grants",
        description="列出所有有效授权（读写码 share_key、上传 key、Web 分享链接、Web 投放链接，不含密钥明文）。",
        schema={"type": "object", "properties": {}},
        annotations=_ann("查看全部有效授权", read_only=True, idempotent=True),
        handler=h_list_grants,
        power_only=True,
    )

    def h_revoke_grant(auth: AuthInfo, a: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        gid = _req_str(a, "id")
        kind = svc.revoke_grant(auth, gid)
        label_map = {
            KIND_SHARE: "分享链接",
            KIND_DROP: "Web 投放链接",
            KIND_SPACE: "Web 读写码 (share_key)",
        }
        label = label_map.get(kind, "上传 key")
        return f"已吊销该{label} (id={gid})。", {"id": gid, "kind": kind}

    register(
        name="revoke_grant",
        description="立即吊销指定的上传 key、分享链接或 Web 投放链接。",
        schema={
            "type": "object",
            "properties": {"id": {"type": "string", "description": "list_grants 中的授权 id"}},
            "required": ["id"],
        },
        annotations=_ann("吊销授权", destructive=True, idempotent=True),
        handler=h_revoke_grant,
        power_only=True,
    )

    def h_storage_usage(auth: AuthInfo, _a: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        objs, total_b, trunc = svc.storage_usage(auth)
        msg = f"对象数: {objs}, 总占用: {human_size(total_b)}"
        if trunc:
            msg += " (对象过多，为下限近似值)"
        return msg, {"objects": objs, "bytes": total_b, "truncated": trunc}

    register(
        name="storage_usage",
        description="统计服务根目录下的对象数与总占用空间。",
        schema={"type": "object", "properties": {}},
        annotations=_ann("统计存储用量", read_only=True, idempotent=True),
        handler=h_storage_usage,
        power_only=True,
    )

    def h_audit_logs(auth: AuthInfo, a: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        recs = svc.query_audit_logs(auth, limit=_opt_int(a, "limit", 50), action=_opt_str(a, "action", ""))
        lines = [
            f"最近 {len(recs)} 条审计记录：",
            "",
            "| 时间 | 角色/凭据 | IP | 动作 | 目标 | 详情 |",
            "|---|---|---|---|---|---|",
        ]
        for r in recs:
            lines.append(
                f"| {_fmt_time(r.ts)} | {r.actor_role}/{r.key_id} | {_cell(r.client_ip or '-')} | "
                f"{r.action} | {_cell(r.target_path or '-')} | {_cell(r.detail or '-')} |"
            )
        return "\n".join(lines), {
            "logs": [
                {
                    "id": r.id,
                    "ts": r.ts.isoformat(),
                    "actor_role": r.actor_role,
                    "key_id": r.key_id,
                    "client_ip": r.client_ip,
                    "action": r.action,
                    "target_path": r.target_path,
                    "detail": r.detail,
                    "ok": r.ok,
                }
                for r in recs
            ]
        }

    register(
        name="query_audit_logs",
        description="查询 SQLite 中记录的操作审计日志（上传、下载、删除、授权、吊销等）。",
        schema={
            "type": "object",
            "properties": {
                "limit": {"type": "integer", "description": "返回条数 1~500，默认 50"},
                "action": {"type": "string", "description": "可选，按动作名过滤（如 request_upload / share_download）"},
            },
        },
        annotations=_ann("查询审计日志", read_only=True, idempotent=True),
        handler=h_audit_logs,
        power_only=True,
    )

    return specs


def build_mcp_servers(svc: Service) -> tuple[Server[Any], Server[Any]]:
    """构建全权限（poweruser）与受限（uploader）两个 MCP Server 实例。"""
    all_specs = _build_registry(svc)
    full_map = {s.tool.name: s for s in all_specs}
    restricted_map = {s.tool.name: s for s in all_specs if not s.power_only}

    def _make_server(instructions: str, tool_map: dict[str, _ToolSpec], *, require_power_server: bool) -> Server[Any]:
        tool_list = [s.tool for s in tool_map.values()]

        async def on_list_tools(_ctx: Any, _params: Any) -> types.ListToolsResult:
            return types.ListToolsResult(tools=tool_list)

        async def on_call_tool(_ctx: Any, params: types.CallToolRequestParams) -> types.CallToolResult:
            auth = current_auth.get()
            if auth is None:
                return _err("unauthorized")
            spec = tool_map.get(params.name)
            if spec is None:
                return _err(f"未知或无权限调用的工具: {params.name}")
            if (require_power_server or spec.power_only) and auth.role != ROLE_POWER:
                return _err("仅 poweruser (API key) 可执行此操作")
            args = dict(params.arguments or {})
            try:
                text, structured = await anyio.to_thread.run_sync(spec.handler, auth, args)
                return _ok(text, structured)
            except ServiceError as exc:
                return _err(str(exc))
            except Exception as exc:
                return _err(f"内部错误: {exc}")

        return Server(
            "rdos",
            version=__version__,
            instructions=instructions,
            on_list_tools=on_list_tools,
            on_call_tool=on_call_tool,
        )

    full = _make_server(POWER_INSTRUCTIONS, full_map, require_power_server=True)
    restricted = _make_server(UPLOADER_INSTRUCTIONS, restricted_map, require_power_server=False)
    return full, restricted
