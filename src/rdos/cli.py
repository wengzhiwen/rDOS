"""rDOS 单二进制风格 CLI：既可启动服务 (rdos serve)，也可作为免落盘并发分片传输客户端 (rdos upload / download)。"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

import httpx
import uvicorn

from . import __version__
from .app import configure_logging, create_app
from .config import ConfigError, load_config
from .paths import base_name, dir_name, human_size
from .store import Store
from .tos import TOSStore


# ---------- Minimal Stateless MCP HTTP Client (for rdos upload / download) ----------


class _MCPClient:
    """轻量级 Streamable HTTP MCP 客户端，用于 CLI 直接调用 rdos 服务。"""

    def __init__(self, base_url: str, token: str, timeout: float = 60.0) -> None:
        self.url = base_url.rstrip("/")
        if not self.url.endswith("/mcp"):
            self.url += "/mcp"
        self.token = token
        self._client = httpx.Client(
            timeout=timeout,
            headers={
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
            },
        )
        self._req_id = 0

    def close(self) -> None:
        self._client.close()

    def _parse_response(self, resp: httpx.Response) -> dict[str, Any]:
        if resp.status_code == 401:
            raise RuntimeError("鉴权失败 (401)：请检查 --key 或 RDOS_API_KEY")
        if resp.status_code >= 400:
            raise RuntimeError(f"MCP HTTP 错误 ({resp.status_code}): {resp.text[:300]}")
        ctype = resp.headers.get("content-type", "")
        if "text/event-stream" in ctype:
            last_data: dict[str, Any] | None = None
            for line in resp.text.splitlines():
                if line.startswith("data:"):
                    raw = line[5:].strip()
                    if raw:
                        last_data = json.loads(raw)
            if last_data is None:
                raise RuntimeError("未从 SSE 响应中解析出 JSON-RPC 结果")
            return last_data
        return resp.json()

    def call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        self._req_id += 1
        payload = {
            "jsonrpc": "2.0",
            "id": self._req_id,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        }
        resp = self._client.post(self.url, json=payload)
        body = self._parse_response(resp)
        if "error" in body and body["error"]:
            raise RuntimeError(f"MCP 错误: {body['error']}")
        result = body.get("result") or {}
        if result.get("isError"):
            texts = [c.get("text", "") for c in (result.get("content") or []) if c.get("type") == "text"]
            raise RuntimeError("\n".join(texts) or f"工具 {name} 返回错误")
        return result.get("structuredContent") or {}


def compute_sha256(file_path: Path) -> str:
    h = hashlib.sha256()
    with file_path.open("rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def _put_with_retry(
    client: httpx.Client,
    url: str,
    data: bytes,
    headers: dict[str, str],
    *,
    retries: int = 3,
) -> str:
    last_exc: Exception | None = None
    for attempt in range(retries):
        try:
            r = client.put(url, content=data, headers=headers)
            if r.status_code in (200, 201, 204):
                return r.headers.get("etag", "").strip().strip('"')
            if r.status_code < 500 and r.status_code != 429:
                raise RuntimeError(f"PUT 失败 ({r.status_code}): {r.text[:200]}")
            last_exc = RuntimeError(f"PUT 瞬时错误 ({r.status_code})")
        except httpx.HTTPError as exc:
            last_exc = exc
        time.sleep(min(2**attempt, 8))
    raise RuntimeError(f"上传重试 {retries} 次后失败: {last_exc}")


def _cmd_serve(args: argparse.Namespace) -> int:
    try:
        cfg = load_config(dotenv_path=args.env_file)
    except ConfigError as exc:
        print(f"配置错误: {exc}", file=sys.stderr)
        return 1

    configure_logging(cfg.log_format)
    if cfg.is_tos_native_warning:
        print(
            f"[WARN] RDOS_TOS_ENDPOINT ({cfg.endpoint}) 似乎是火山原生端点，请改用 S3 兼容端点 tos-s3-<region>.volces.com",
            file=sys.stderr,
        )

    try:
        store = Store(cfg.db_path)
    except Exception as exc:
        print(f"打开 SQLite 数据库失败 ({cfg.db_path}): {exc}", file=sys.stderr)
        return 1

    try:
        tos_store = TOSStore(cfg)
        tos_store.check_bucket()
    except Exception as exc:
        store.close()
        print(f"对象存储连通性检查失败: {exc}", file=sys.stderr)
        return 1

    app = create_app(cfg, store, tos_store)
    host = args.host or cfg.host
    port = args.port or cfg.port
    print(
        f"rdos v{__version__} 启动中 -> http://{host}:{port} "
        f"(bucket={cfg.bucket}, root={cfg.root_prefix or '(整桶)'}, db={cfg.db_path})"
    )

    try:
        uvicorn.run(
            app,
            host=host,
            port=port,
            log_level="warning",
            timeout_keep_alive=120,
        )
    except BaseException as exc:
        if isinstance(exc, KeyboardInterrupt):
            return 0
        print(f"服务启动或运行异常: {exc}", file=sys.stderr)
        return 1
    finally:
        store.close()
    return 0


def _cmd_upload(args: argparse.Namespace) -> int:
    local = Path(args.local_file)
    if not local.is_file():
        print(f"本地文件不存在: {local}", file=sys.stderr)
        return 1
    url = args.url or os.environ.get("RDOS_PUBLIC_URL", "http://127.0.0.1:8080")
    key = args.key or os.environ.get("RDOS_API_KEY", "")
    if not key:
        print("请通过 --key 或环境变量 RDOS_API_KEY 提供凭据", file=sys.stderr)
        return 1

    size = local.stat().st_size
    sha256 = "" if args.no_hash else compute_sha256(local)
    remote = args.remote_path.strip().lstrip("/")
    directory = dir_name(remote)
    filename = base_name(remote) or local.name

    mcp = _MCPClient(url, key)
    try:
        plan_args: dict[str, Any] = {
            "directory": directory,
            "filename": filename,
            "size_bytes": size,
            "allow_overwrite": args.overwrite,
        }
        if args.part_mb > 0:
            plan_args["part_size_mb"] = args.part_mb
        if sha256:
            plan_args["sha256"] = sha256
        if args.retain_days > 0:
            plan_args["retain_days"] = args.retain_days

        plan = mcp.call_tool("request_upload", plan_args)
        mode = plan.get("mode")
        if mode == "direct":
            put_url = plan["url"]
            headers = dict(plan.get("required_headers") or {})
            headers["Content-Length"] = str(size)
            with httpx.Client(timeout=None) as http:
                with local.open("rb") as f:
                    resp = http.put(put_url, content=f, headers=headers)
                    if resp.status_code not in (200, 201, 204):
                        raise RuntimeError(f"直传失败 ({resp.status_code}): {resp.text[:200]}")
            print(f"上传完成 (direct): {plan['path']} ({human_size(size)})")
            return 0

        upload_id = plan["upload_id"]
        part_size = int(plan["part_size_bytes"])
        part_count = int(plan["part_count"])
        print(f"分片上传开始: {plan['path']} ({human_size(size)}, {part_count} 片 × {human_size(part_size)})")

        # 获取全部分片 URL（若超过 200 片自动分批拉取）
        url_map: dict[int, str] = {}
        for idx, u in enumerate(plan.get("part_urls") or [], start=1):
            url_map[idx] = u
        missing_url_nums = [n for n in range(1, part_count + 1) if n not in url_map]
        for start_i in range(0, len(missing_url_nums), 200):
            batch = missing_url_nums[start_i : start_i + 200]
            res = mcp.call_tool(
                "get_part_upload_urls",
                {"directory": directory, "filename": filename, "upload_id": upload_id, "part_numbers": batch},
            )
            for item in res.get("parts") or []:
                url_map[int(item["part"])] = item["url"]

        def _upload_one(part_no: int) -> tuple[int, str]:
            offset = (part_no - 1) * part_size
            with local.open("rb") as f:
                f.seek(offset)
                chunk = f.read(part_size)
            with httpx.Client(timeout=300.0) as http:
                etag = _put_with_retry(http, url_map[part_no], chunk, {"Content-Length": str(len(chunk))})
            return part_no, etag

        done = 0
        etags_by_num: dict[int, str] = {}
        try:
            with ThreadPoolExecutor(max_workers=max(1, min(args.concurrency, 16))) as pool:
                futs = [pool.submit(_upload_one, n) for n in range(1, part_count + 1)]
                for fut in as_completed(futs):
                    pno, etag = fut.result()
                    etags_by_num[pno] = etag
                    done += 1
                    print(f"\r进度: {done}/{part_count} 片", end="", flush=True)
            print()
            ordered_etags = [etags_by_num[n] for n in range(1, part_count + 1)]
            mcp.call_tool(
                "complete_upload",
                {
                    "directory": directory,
                    "filename": filename,
                    "upload_id": upload_id,
                    "etags": ordered_etags,
                },
            )
            print(f"上传完成 (multipart): {plan['path']} ({human_size(size)})")
            return 0
        except Exception:
            print(f"\n上传中断，可使用 upload_id={upload_id} 断点续传，或调用 abort_upload 清理。", file=sys.stderr)
            raise
    except Exception as exc:
        print(f"上传失败: {exc}", file=sys.stderr)
        return 1
    finally:
        mcp.close()


def _cmd_download(args: argparse.Namespace) -> int:
    url = args.url or os.environ.get("RDOS_PUBLIC_URL", "http://127.0.0.1:8080")
    key = args.key or os.environ.get("RDOS_API_KEY", "")
    if not key:
        print("请通过 --key 或环境变量 RDOS_API_KEY 提供凭据", file=sys.stderr)
        return 1

    remote = args.remote_path.strip().lstrip("/")
    target = Path(args.local_file) if args.local_file else Path(base_name(remote))

    mcp = _MCPClient(url, key)
    try:
        stat = mcp.call_tool("stat_file", {"path": remote}).get("file") or {}
        expected_sha = str(stat.get("sha256", "") or "")
        dl = mcp.call_tool("get_download_url", {"path": remote, "as_attachment": True})
        dl_url = dl["url"]

        h = hashlib.sha256()
        total = 0
        tmp = target.with_suffix(target.suffix + ".part")
        with httpx.Client(timeout=None, follow_redirects=True) as http:
            with http.stream("GET", dl_url) as resp:
                if resp.status_code >= 400:
                    raise RuntimeError(f"下载失败 ({resp.status_code})")
                with tmp.open("wb") as f:
                    for chunk in resp.iter_bytes(chunk_size=1 << 20):
                        f.write(chunk)
                        h.update(chunk)
                        total += len(chunk)
        got_sha = h.hexdigest()
        if expected_sha and got_sha != expected_sha:
            tmp.unlink(missing_ok=True)
            raise RuntimeError(f"SHA-256 校验失败: 期望 {expected_sha}, 实际 {got_sha}")
        tmp.replace(target)
        verify_msg = " (SHA-256 校验通过)" if expected_sha else ""
        print(f"下载完成: {target} ({human_size(total)}){verify_msg}")
        return 0
    except Exception as exc:
        print(f"下载失败: {exc}", file=sys.stderr)
        return 1
    finally:
        mcp.close()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="rdos", description=f"rDOS v{__version__} 文件暂存交换服务与传输工具")
    parser.add_argument("--version", action="version", version=f"rdos {__version__}")
    sub = parser.add_subparsers(dest="command")

    p_serve = sub.add_parser("serve", help="启动 rDOS HTTP/MCP 服务（默认命令）")
    p_serve.add_argument("--host", default="", help="覆盖监听主机")
    p_serve.add_argument("--port", type=int, default=0, help="覆盖监听端口")
    p_serve.add_argument("--env-file", default=None, help="指定 .env 配置文件路径")

    sub.add_parser("init-key", help="生成强随机 RDOS_API_KEY")

    p_up = sub.add_parser("upload", help="零额外占盘并发上传本地文件到 rDOS")
    p_up.add_argument("local_file", help="本地文件路径")
    p_up.add_argument("remote_path", help="远端目标路径（如 dataset/archive.tar）")
    p_up.add_argument("--url", default="", help="rDOS 服务地址（默认 RDOS_PUBLIC_URL）")
    p_up.add_argument("--key", default="", help="API key 或上传 key（默认 RDOS_API_KEY）")
    p_up.add_argument("--part-mb", type=int, default=0, help="强制分片大小 (MiB)")
    p_up.add_argument("--concurrency", type=int, default=4, help="并发分片上传线程数，默认 4")
    p_up.add_argument("--overwrite", action="store_true", help="目标已存在时允许覆盖")
    p_up.add_argument("--retain-days", type=int, default=0, help="保留天数，到期自动清理")
    p_up.add_argument("--no-hash", action="store_true", help="跳过本地 SHA-256 计算")

    p_dl = sub.add_parser("download", help="从 rDOS 下载文件并自动核验 SHA-256")
    p_dl.add_argument("remote_path", help="远端文件路径")
    p_dl.add_argument("local_file", nargs="?", default="", help="本地保存路径（默认同名）")
    p_dl.add_argument("--url", default="", help="rDOS 服务地址")
    p_dl.add_argument("--key", default="", help="API key")

    return parser


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if not raw_argv or (raw_argv[0].startswith("-") and raw_argv[0] not in ("-h", "--help", "--version")):
        raw_argv = ["serve", *raw_argv]
    args = parser.parse_args(raw_argv)

    if args.command == "init-key":
        print(secrets.token_hex(24))
        raise SystemExit(0)
    if args.command == "upload":
        raise SystemExit(_cmd_upload(args))
    if args.command == "download":
        raise SystemExit(_cmd_download(args))
    raise SystemExit(_cmd_serve(args))


if __name__ == "__main__":
    main()
