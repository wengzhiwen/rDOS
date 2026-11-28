"""Web 分享页 (/s/{token}, /d/{token})、Web 上传投放页 (/u/{token}) 与健康探针路由。"""

from __future__ import annotations

import hashlib
import hmac
from importlib import resources
from typing import Any

import anyio
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
from starlette.routing import Route

from . import __version__
from .auth import ROLE_DROP, ROLE_SHARE, AuthInfo, extract_client_ip
from .paths import (
    base_name,
    content_disposition,
    is_safe_inline_preview,
)
from .service import (
    ConflictError,
    NotFoundError,
    PermissionDeniedError,
    PlanUploadArgs,
    QuotaExceededError,
    Service,
    ServiceError,
    ValidationError,
)
from .store import KIND_DROP, KIND_SHARE, Grant, verify_passcode

SHARE_DOWNLOAD_TTL_SECONDS = 3600

_SHARE_HTML_CSP = (
    "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
    "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'"
)
_DROP_HTML_CSP = (
    "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
    "img-src 'self' data:; connect-src 'self' https: http:; frame-ancestors 'none'; base-uri 'none'"
)


def _load_static_html(filename: str) -> str:
    return resources.files("rdos.static").joinpath(filename).read_text(encoding="utf-8")


def _no_store_headers() -> dict[str, str]:
    return {
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
    }


def _html_response(html: str, *, csp: str) -> HTMLResponse:
    headers = _no_store_headers()
    headers["X-Frame-Options"] = "DENY"
    headers["Content-Security-Policy"] = csp
    return HTMLResponse(html, headers=headers)


def _json_response(data: Any, status_code: int = 200) -> JSONResponse:
    return JSONResponse(data, status_code=status_code, headers=_no_store_headers())


def _passcode_cookie_name(grant_id: str) -> str:
    return f"rdos_pass_{grant_id}"


def _passcode_cookie_sig(api_key: str, grant: Grant) -> str:
    msg = f"{grant.id}:{grant.passcode_hash}".encode("utf-8")
    return hmac.new(api_key.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def _is_passcode_satisfied(request: Request, api_key: str, grant: Grant) -> bool:
    if not grant.has_passcode:
        return True
    expected = _passcode_cookie_sig(api_key, grant)
    cookie_val = request.cookies.get(_passcode_cookie_name(grant.id), "")
    if cookie_val and hmac.compare_digest(cookie_val, expected):
        return True
    header_code = request.headers.get("x-rdos-passcode", "").strip()
    if header_code and verify_passcode(header_code, grant.passcode_hash):
        return True
    return False


def _status_for_error(exc: ServiceError) -> int:
    if isinstance(exc, PermissionDeniedError):
        return 403
    if isinstance(exc, NotFoundError):
        return 404
    if isinstance(exc, ConflictError):
        return 409
    if isinstance(exc, QuotaExceededError):
        return 413
    if isinstance(exc, ValidationError):
        return 400
    return 400


def build_web_routes(svc: Service) -> list[Route]:
    share_html = _load_static_html("share.html")
    drop_html = _load_static_html("drop.html")

    def _client_ip(request: Request) -> str:
        host = request.client.host if request.client else ""
        return extract_client_ip(request.headers, host, trust_proxy=svc.cfg.trust_proxy)

    def _is_https_request(request: Request) -> bool:
        if request.url.scheme == "https":
            return True
        if svc.cfg.trust_proxy and request.headers.get("x-forwarded-proto", "").lower() == "https":
            return True
        return False

    # ---------- 基础与健康探针 ----------

    async def index(_request: Request) -> Response:
        text = (
            f"rdos v{__version__} 文件暂存交换服务\n\n"
            "MCP 端点: POST /mcp (Bearer API key 或上传 key)\n"
            "Web 分享页: /s/<token>\n"
            "单文件直下短链: /d/<token>\n"
            "Web 拖拽上传页: /u/<token>\n"
            "健康检查: /healthz (存活) · /readyz (就绪)\n"
        )
        return PlainTextResponse(text, headers=_no_store_headers())

    async def healthz(_request: Request) -> Response:
        return PlainTextResponse(f"ok {__version__}\n", headers=_no_store_headers())

    async def readyz(_request: Request) -> Response:
        try:
            await anyio.to_thread.run_sync(svc.store.ping)
            await anyio.to_thread.run_sync(svc.os.check_bucket)
            return _json_response({"ok": True, "version": __version__}, 200)
        except Exception as exc:
            return _json_response({"ok": False, "error": str(exc)}, 503)

    # ---------- Web 分享页 (/s/{token} & /d/{token} & /api/share/{token}/*) ----------

    def _share_grant(token: str) -> Grant | None:
        return svc.store.lookup(KIND_SHARE, token)

    def _share_auth(grant: Grant, client_ip: str) -> AuthInfo:
        return AuthInfo(
            role=ROLE_SHARE,
            scope=grant.directory,
            key_id=grant.id,
            grant=grant,
            client_ip=client_ip,
        )

    async def share_page(_request: Request) -> Response:
        return _html_response(share_html, csp=_SHARE_HTML_CSP)

    async def share_unlock(request: Request) -> Response:
        token = request.path_params["token"]
        grant = await anyio.to_thread.run_sync(_share_grant, token)
        if grant is None:
            return _json_response({"error": "分享链接无效或已过期"}, 401)
        if not grant.has_passcode:
            return _json_response({"ok": True})
        try:
            body = await request.json()
        except Exception:
            return _json_response({"error": "请求体须为 JSON"}, 400)
        code = str((body or {}).get("passcode", "")).strip()
        ok = await anyio.to_thread.run_sync(verify_passcode, code, grant.passcode_hash)
        if not ok:
            return _json_response({"error": "提取码不正确"}, 403)
        resp = _json_response({"ok": True})
        max_age = max(60, int((grant.expires_at - svc.now()).total_seconds()))
        resp.set_cookie(
            key=_passcode_cookie_name(grant.id),
            value=_passcode_cookie_sig(svc.cfg.api_key, grant),
            max_age=min(max_age, 12 * 3600),
            httponly=True,
            samesite="lax",
            secure=_is_https_request(request),
            path="/",
        )
        return resp

    async def share_meta(request: Request) -> Response:
        token = request.path_params["token"]
        grant = await anyio.to_thread.run_sync(_share_grant, token)
        if grant is None:
            return _json_response({"error": "分享链接无效或已过期"}, 401)
        if not _is_passcode_satisfied(request, svc.cfg.api_key, grant):
            return _json_response(
                {
                    "locked": True,
                    "has_passcode": True,
                    "expires_at": grant.expires_at.isoformat(),
                    "is_single_file": grant.is_single_file,
                }
            )

        payload: dict[str, Any] = {
            "locked": False,
            "has_passcode": grant.has_passcode,
            "root": grant.directory,
            "note": grant.note,
            "expires_at": grant.expires_at.isoformat(),
            "is_single_file": grant.is_single_file,
            "max_downloads": grant.max_downloads,
            "download_count": grant.download_count,
        }
        if grant.is_single_file:
            auth = _share_auth(grant, _client_ip(request))
            try:
                fi = await anyio.to_thread.run_sync(svc.stat_file, auth, base_name(grant.target_file))
                payload["file"] = {
                    "name": base_name(fi.path),
                    "path": fi.path,
                    "size": fi.size,
                    "content_type": fi.content_type,
                    "sha256": fi.sha256,
                    "mtime": fi.mtime.isoformat() if fi.mtime else None,
                    "previewable": is_safe_inline_preview(fi.path, fi.content_type),
                }
            except ServiceError as exc:
                return _json_response({"error": str(exc)}, _status_for_error(exc))
        return _json_response(payload)

    async def share_list(request: Request) -> Response:
        token = request.path_params["token"]
        grant = await anyio.to_thread.run_sync(_share_grant, token)
        if grant is None:
            return _json_response({"error": "分享链接无效或已过期"}, 401)
        if not _is_passcode_satisfied(request, svc.cfg.api_key, grant):
            return _json_response({"error": "请先输入提取码解锁"}, 403)

        auth = _share_auth(grant, _client_ip(request))
        path = request.query_params.get("path", "")
        cont = request.query_params.get("continuation", "")
        try:
            res = await anyio.to_thread.run_sync(
                lambda: svc.list_files(auth, path, recursive=False, max_keys=500, cont_token=cont)
            )
        except ServiceError as exc:
            return _json_response({"error": str(exc)}, _status_for_error(exc))

        entries = [
            {
                "name": e.name,
                "path": e.path,
                "is_dir": e.is_dir,
                "size": e.size,
                "mtime": e.mtime.isoformat() if e.mtime else None,
                "previewable": False if e.is_dir else is_safe_inline_preview(e.name),
            }
            for e in res.entries
        ]
        return _json_response(
            {
                "path": res.path,
                "entries": entries,
                "truncated": res.truncated,
                "next_token": res.next_token,
            }
        )

    async def _perform_share_download(request: Request, grant: Grant, key: str, mode: str) -> Response:
        client_ip = _client_ip(request)
        auth = _share_auth(grant, client_ip)
        try:
            if grant.is_single_file:
                abs_p = grant.target_file
                fi = await anyio.to_thread.run_sync(svc.stat_file, auth, base_name(abs_p))
            else:
                abs_p = svc.abs_file_path(auth, key)
                fi = await anyio.to_thread.run_sync(svc.stat_file, auth, key)
        except ServiceError as exc:
            return _json_response({"error": str(exc)}, _status_for_error(exc))

        # 原子校验并递增下载次数
        allowed = await anyio.to_thread.run_sync(svc.store.consume_download, grant.id)
        if not allowed:
            return _json_response({"error": "该分享链接已达到最大下载次数或已失效"}, 410)

        # 安全策略：对 HTML/SVG/JS/XML 等活跃内容强制 attachment，防范自定义域名 Stored XSS
        fname = base_name(abs_p)
        if mode == "inline" and is_safe_inline_preview(fname, fi.content_type):
            disposition = "inline"
        else:
            disposition = "attachment"

        try:
            url = await anyio.to_thread.run_sync(
                lambda: svc.os.presign_get(
                    abs_p,
                    SHARE_DOWNLOAD_TTL_SECONDS,
                    content_disposition=content_disposition(fname, disposition),
                )
            )
        except Exception as exc:
            return _json_response({"error": str(exc)}, 500)

        await anyio.to_thread.run_sync(
            lambda: svc.store.record_audit(
                actor_role=ROLE_SHARE,
                key_id=grant.id,
                client_ip=client_ip,
                action="share_download",
                target_path=abs_p,
                detail=f"mode={disposition}",
            )
        )
        return RedirectResponse(url=url, status_code=302, headers=_no_store_headers())

    async def share_download(request: Request) -> Response:
        token = request.path_params["token"]
        grant = await anyio.to_thread.run_sync(_share_grant, token)
        if grant is None:
            return _json_response({"error": "分享链接无效或已过期"}, 401)
        if not _is_passcode_satisfied(request, svc.cfg.api_key, grant):
            return _json_response({"error": "请先输入提取码解锁"}, 403)
        key = request.query_params.get("key", "")
        if not grant.is_single_file and not key.strip():
            return _json_response({"error": "key 无效"}, 400)
        mode = request.query_params.get("mode", "att")
        return await _perform_share_download(request, grant, key, mode)

    async def direct_short_download(request: Request) -> Response:
        """单文件可吊销直下短链 /d/{token}；若有提取码且未解锁，跳转到 /s/{token}。"""
        token = request.path_params["token"]
        grant = await anyio.to_thread.run_sync(_share_grant, token)
        if grant is None:
            return _json_response({"error": "下载链接无效或已过期"}, 401)
        if not grant.is_single_file:
            return RedirectResponse(url=f"/s/{token}", status_code=302, headers=_no_store_headers())
        if not _is_passcode_satisfied(request, svc.cfg.api_key, grant):
            return RedirectResponse(url=f"/s/{token}", status_code=302, headers=_no_store_headers())
        return await _perform_share_download(request, grant, base_name(grant.target_file), "att")

    # ---------- Web 上传投放页 (/u/{token} & /api/drop/{token}/*) ----------

    def _drop_grant(token: str) -> Grant | None:
        return svc.store.lookup(KIND_DROP, token)

    def _drop_auth(grant: Grant, client_ip: str) -> AuthInfo:
        return AuthInfo(
            role=ROLE_DROP,
            scope=grant.directory,
            key_id=grant.id,
            grant=grant,
            client_ip=client_ip,
        )

    async def drop_page(_request: Request) -> Response:
        return _html_response(drop_html, csp=_DROP_HTML_CSP)

    async def drop_unlock(request: Request) -> Response:
        token = request.path_params["token"]
        grant = await anyio.to_thread.run_sync(_drop_grant, token)
        if grant is None:
            return _json_response({"error": "上传链接无效或已过期"}, 401)
        if not grant.has_passcode:
            return _json_response({"ok": True})
        try:
            body = await request.json()
        except Exception:
            return _json_response({"error": "请求体须为 JSON"}, 400)
        code = str((body or {}).get("passcode", "")).strip()
        ok = await anyio.to_thread.run_sync(verify_passcode, code, grant.passcode_hash)
        if not ok:
            return _json_response({"error": "提取码不正确"}, 403)
        resp = _json_response({"ok": True})
        max_age = max(60, int((grant.expires_at - svc.now()).total_seconds()))
        resp.set_cookie(
            key=_passcode_cookie_name(grant.id),
            value=_passcode_cookie_sig(svc.cfg.api_key, grant),
            max_age=min(max_age, 12 * 3600),
            httponly=True,
            samesite="lax",
            secure=_is_https_request(request),
            path="/",
        )
        return resp

    async def drop_meta(request: Request) -> Response:
        token = request.path_params["token"]
        grant = await anyio.to_thread.run_sync(_drop_grant, token)
        if grant is None:
            return _json_response({"error": "上传链接无效或已过期"}, 401)
        if not _is_passcode_satisfied(request, svc.cfg.api_key, grant):
            return _json_response(
                {
                    "locked": True,
                    "has_passcode": True,
                    "expires_at": grant.expires_at.isoformat(),
                }
            )
        return _json_response(
            {
                "locked": False,
                "has_passcode": grant.has_passcode,
                "root": grant.directory,
                "note": grant.note,
                "blind": grant.blind,
                "max_size_mb": grant.max_size_mb,
                "max_total_mb": grant.max_total_mb,
                "max_files": grant.max_files,
                "upload_count": grant.upload_count,
                "uploaded_bytes": grant.uploaded_bytes,
                "expires_at": grant.expires_at.isoformat(),
            }
        )

    async def drop_list(request: Request) -> Response:
        token = request.path_params["token"]
        grant = await anyio.to_thread.run_sync(_drop_grant, token)
        if grant is None:
            return _json_response({"error": "上传链接无效或已过期"}, 401)
        if not _is_passcode_satisfied(request, svc.cfg.api_key, grant):
            return _json_response({"error": "请先输入提取码解锁"}, 403)
        if grant.blind:
            return _json_response({"error": "盲投收件箱不允许查看已有文件"}, 403)
        auth = _drop_auth(grant, _client_ip(request))
        try:
            res = await anyio.to_thread.run_sync(lambda: svc.list_files(auth, "", max_keys=200))
        except ServiceError as exc:
            return _json_response({"error": str(exc)}, _status_for_error(exc))
        return _json_response(
            {
                "entries": [
                    {
                        "name": e.name,
                        "path": e.path,
                        "is_dir": e.is_dir,
                        "size": e.size,
                        "mtime": e.mtime.isoformat() if e.mtime else None,
                    }
                    for e in res.entries
                ]
            }
        )

    async def drop_plan(request: Request) -> Response:
        token = request.path_params["token"]
        grant = await anyio.to_thread.run_sync(_drop_grant, token)
        if grant is None:
            return _json_response({"error": "上传链接无效或已过期"}, 401)
        if not _is_passcode_satisfied(request, svc.cfg.api_key, grant):
            return _json_response({"error": "请先输入提取码解锁"}, 403)
        try:
            body = await request.json()
        except Exception:
            return _json_response({"error": "请求体须为 JSON"}, 400)
        b = body or {}
        auth = _drop_auth(grant, _client_ip(request))
        size_bytes = int(b.get("size_bytes", 0) or 0)
        # 浏览器端超过 64MiB 自动切 16MiB 分片以支持进度条和断点重试
        part_size_mb = int(b.get("part_size_mb", 0) or 0)
        if part_size_mb == 0 and size_bytes > (64 << 20):
            part_size_mb = 16
        args = PlanUploadArgs(
            directory=str(b.get("directory", "") or ""),
            filename=str(b.get("filename", "") or ""),
            size_bytes=size_bytes,
            expires_minutes=min(int(b.get("expires_minutes", 360) or 360), 1440),
            part_size_mb=part_size_mb,
            content_type=str(b.get("content_type", "") or ""),
            allow_overwrite=bool(b.get("allow_overwrite", False)),
            sha256=str(b.get("sha256", "") or ""),
        )
        try:
            plan = await anyio.to_thread.run_sync(svc.plan_upload, auth, args)
        except ServiceError as exc:
            return _json_response({"error": str(exc)}, _status_for_error(exc))
        return _json_response(
            {
                "mode": plan.mode,
                "path": plan.path,
                "url": plan.url,
                "upload_id": plan.upload_id,
                "part_size": plan.part_size,
                "part_count": plan.part_count,
                "part_urls": plan.part_urls,
                "required_headers": plan.required_headers,
                "expires_at": plan.expires_at.isoformat(),
            }
        )

    async def drop_part_urls(request: Request) -> Response:
        token = request.path_params["token"]
        grant = await anyio.to_thread.run_sync(_drop_grant, token)
        if grant is None:
            return _json_response({"error": "上传链接无效或已过期"}, 401)
        if not _is_passcode_satisfied(request, svc.cfg.api_key, grant):
            return _json_response({"error": "请先输入提取码解锁"}, 403)
        try:
            b = (await request.json()) or {}
        except Exception:
            return _json_response({"error": "请求体须为 JSON"}, 400)
        auth = _drop_auth(grant, _client_ip(request))
        try:
            parts = await anyio.to_thread.run_sync(
                lambda: svc.get_part_urls(
                    auth,
                    str(b.get("directory", "") or ""),
                    str(b.get("filename", "") or ""),
                    str(b.get("upload_id", "") or ""),
                    [int(x) for x in (b.get("part_numbers") or [])],
                    expires_minutes=120,
                )
            )
        except ServiceError as exc:
            return _json_response({"error": str(exc)}, _status_for_error(exc))
        return _json_response({"parts": [{"part": p.part, "url": p.url} for p in parts]})

    async def drop_complete(request: Request) -> Response:
        token = request.path_params["token"]
        grant = await anyio.to_thread.run_sync(_drop_grant, token)
        if grant is None:
            return _json_response({"error": "上传链接无效或已过期"}, 401)
        if not _is_passcode_satisfied(request, svc.cfg.api_key, grant):
            return _json_response({"error": "请先输入提取码解锁"}, 403)
        try:
            b = (await request.json()) or {}
        except Exception:
            return _json_response({"error": "请求体须为 JSON"}, 400)
        auth = _drop_auth(grant, _client_ip(request))
        etags = b.get("etags")
        try:
            fi = await anyio.to_thread.run_sync(
                lambda: svc.complete_upload(
                    auth,
                    str(b.get("directory", "") or ""),
                    str(b.get("filename", "") or ""),
                    str(b.get("upload_id", "") or ""),
                    etags if isinstance(etags, list) and etags else None,
                )
            )
        except ServiceError as exc:
            return _json_response({"error": str(exc)}, _status_for_error(exc))
        return _json_response({"ok": True, "path": fi.path, "size": fi.size, "etag": fi.etag})

    async def drop_abort(request: Request) -> Response:
        token = request.path_params["token"]
        grant = await anyio.to_thread.run_sync(_drop_grant, token)
        if grant is None:
            return _json_response({"error": "上传链接无效或已过期"}, 401)
        if not _is_passcode_satisfied(request, svc.cfg.api_key, grant):
            return _json_response({"error": "请先输入提取码解锁"}, 403)
        try:
            b = (await request.json()) or {}
        except Exception:
            return _json_response({"error": "请求体须为 JSON"}, 400)
        auth = _drop_auth(grant, _client_ip(request))
        try:
            await anyio.to_thread.run_sync(
                svc.abort_upload,
                auth,
                str(b.get("directory", "") or ""),
                str(b.get("filename", "") or ""),
                str(b.get("upload_id", "") or ""),
            )
        except ServiceError as exc:
            return _json_response({"error": str(exc)}, _status_for_error(exc))
        return _json_response({"ok": True})

    return [
        Route("/", index, methods=["GET"]),
        Route("/healthz", healthz, methods=["GET"]),
        Route("/readyz", readyz, methods=["GET"]),
        Route("/s/{token:str}", share_page, methods=["GET"]),
        Route("/d/{token:str}", direct_short_download, methods=["GET"]),
        Route("/api/share/{token:str}/unlock", share_unlock, methods=["POST"]),
        Route("/api/share/{token:str}/meta", share_meta, methods=["GET"]),
        Route("/api/share/{token:str}/list", share_list, methods=["GET"]),
        Route("/api/share/{token:str}/download", share_download, methods=["GET"]),
        Route("/u/{token:str}", drop_page, methods=["GET"]),
        Route("/api/drop/{token:str}/unlock", drop_unlock, methods=["POST"]),
        Route("/api/drop/{token:str}/meta", drop_meta, methods=["GET"]),
        Route("/api/drop/{token:str}/list", drop_list, methods=["GET"]),
        Route("/api/drop/{token:str}/plan", drop_plan, methods=["POST"]),
        Route("/api/drop/{token:str}/part-urls", drop_part_urls, methods=["POST"]),
        Route("/api/drop/{token:str}/complete", drop_complete, methods=["POST"]),
        Route("/api/drop/{token:str}/abort", drop_abort, methods=["POST"]),
    ]
