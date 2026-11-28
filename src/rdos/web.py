"""Web GUI 工作空间 (/ 与 /k/{key} 与 /api/space/*)、只读分享页 (/s/{token}, /d/{token})、盲投页 (/u/{token}) 与探针路由。"""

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
from .auth import ROLE_DROP, ROLE_SHARE, ROLE_SPACE, AuthInfo, SlidingWindowRateLimiter, extract_client_ip
from .markdown import render_markdown
from .paths import (
    base_name,
    content_disposition,
    is_safe_inline_preview,
    preview_kind,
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
from .store import KIND_DROP, KIND_SHARE, KIND_SPACE, Grant, verify_passcode

SHARE_DOWNLOAD_TTL_SECONDS = 3600
SPACE_COOKIE_NAME = "rdos_space_sess"

_SHARE_HTML_CSP = (
    "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
    "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'"
)
_DROP_HTML_CSP = (
    "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
    "img-src 'self' data:; connect-src 'self' https: http:; frame-ancestors 'none'; base-uri 'none'"
)
_SPACE_HTML_CSP = (
    "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
    "img-src 'self' data: blob: https: http:; media-src 'self' blob: https: http:; "
    "frame-src 'self' https: http:; connect-src 'self' https: http:; "
    "manifest-src 'self' data:; frame-ancestors 'none'; base-uri 'none'"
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


def _space_cookie_sig(api_key: str, grant: Grant) -> str:
    msg = f"space:{grant.id}:{grant.secret_hash}".encode("utf-8")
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
    space_html = _load_static_html("space.html")
    share_html = _load_static_html("share.html")
    drop_html = _load_static_html("drop.html")
    # 针对短码兑换接口独立防爆破限流：单 IP 每分钟最多允许 10 次错误短码尝试
    failed_key_limiter = SlidingWindowRateLimiter(max_per_minute=10)

    def _client_ip(request: Request) -> str:
        host = request.client.host if request.client else ""
        return extract_client_ip(request.headers, host, trust_proxy=svc.cfg.trust_proxy)

    def _is_https_request(request: Request) -> bool:
        if request.url.scheme == "https":
            return True
        if svc.cfg.trust_proxy and request.headers.get("x-forwarded-proto", "").lower() == "https":
            return True
        return False

    # ---------- 基础入口与健康探针 ----------

    async def index(_request: Request) -> Response:
        return _html_response(space_html, csp=_SPACE_HTML_CSP)

    async def healthz(_request: Request) -> Response:
        return PlainTextResponse(f"ok {__version__}\n", headers=_no_store_headers())

    async def readyz(_request: Request) -> Response:
        try:
            await anyio.to_thread.run_sync(svc.store.ping)
            await anyio.to_thread.run_sync(svc.os.check_bucket)
            return _json_response({"ok": True, "version": __version__}, 200)
        except Exception as exc:
            return _json_response({"ok": False, "error": str(exc)}, 503)

    # ---------- Send Anywhere 风格读写工作空间 (/ , /k/{key} , /api/space/*) ----------

    def _lookup_space_from_request_sync(header_key: str, cookie_val: str) -> Grant | None:
        if header_key:
            g = svc.store.lookup_space_key(header_key)
            if g is not None:
                svc.store.touch_grant(g.id)
            return g
        if not cookie_val or "." not in cookie_val:
            return None
        gid, sig = cookie_val.split(".", 1)
        if not gid or not sig:
            return None
        g = svc.store.get_grant(gid)
        if g is None or g.kind != KIND_SPACE or g.revoked_at is not None:
            return None
        if g.expires_at <= svc.now():
            return None
        expected = _space_cookie_sig(svc.cfg.api_key, g)
        if not hmac.compare_digest(sig, expected):
            return None
        return g

    async def _require_space(request: Request) -> tuple[Grant | None, AuthInfo | None, Response | None]:
        hdr_key = request.headers.get("x-rdos-share-key", "").strip()
        cookie_val = request.cookies.get(SPACE_COOKIE_NAME, "").strip()
        grant = await anyio.to_thread.run_sync(_lookup_space_from_request_sync, hdr_key, cookie_val)
        if grant is None:
            return None, None, _json_response({"error": "读写码无效、已过期或已退出，请重新输入 Share Key"}, 401)
        ip = _client_ip(request)
        auth = AuthInfo(
            role=ROLE_SPACE,
            scope=grant.directory,
            key_id=grant.id,
            grant=grant,
            client_ip=ip,
        )
        return grant, auth, None

    def _set_space_cookie(resp: Response, request: Request, grant: Grant) -> None:
        rem = max(60, int((grant.expires_at - svc.now()).total_seconds()))
        sig = _space_cookie_sig(svc.cfg.api_key, grant)
        resp.set_cookie(
            key=SPACE_COOKIE_NAME,
            value=f"{grant.id}.{sig}",
            max_age=min(rem, 30 * 86400),
            httponly=True,
            samesite="lax",
            secure=_is_https_request(request),
            path="/",
        )

    def _space_session_payload(grant: Grant) -> dict[str, Any]:
        rem = max(0, int((grant.expires_at - svc.now()).total_seconds()))
        return {
            "authenticated": True,
            "id": grant.id,
            "key_hint": grant.key_hint,
            "root": grant.directory,
            "note": grant.note,
            "expires_at": grant.expires_at.isoformat(),
            "remaining_seconds": rem,
            "max_size_mb": grant.max_size_mb,
            "max_total_mb": grant.max_total_mb,
            "max_files": grant.max_files,
            "upload_count": grant.upload_count,
            "uploaded_bytes": grant.uploaded_bytes,
            "download_count": grant.download_count,
            "inline_max_bytes": svc.cfg.inline_text_max_bytes,
        }

    async def space_quick_entry(request: Request) -> Response:
        """扫码或短链 /k/{key} 一键兑换 Cookie 后 302 回首页，避免地址栏常驻明文 key。"""
        raw_key = request.path_params.get("key", "")
        ip = _client_ip(request) or "unknown"
        grant = await anyio.to_thread.run_sync(svc.store.lookup_space_key, raw_key)
        if grant is None:
            allowed, _ = failed_key_limiter.allow(ip)
            err_code = "rate_limited" if not allowed else "invalid_key"
            return RedirectResponse(url=f"/?err={err_code}", status_code=302, headers=_no_store_headers())
        await anyio.to_thread.run_sync(svc.store.touch_grant, grant.id)
        await anyio.to_thread.run_sync(
            lambda: svc.store.record_audit(
                actor_role=ROLE_SPACE,
                key_id=grant.id,
                client_ip=ip,
                action="space_login",
                target_path=grant.directory or "/",
                detail="via=quick_link",
            )
        )
        resp = RedirectResponse(url="/", status_code=302, headers=_no_store_headers())
        _set_space_cookie(resp, request, grant)
        return resp

    async def space_auth(request: Request) -> Response:
        ip = _client_ip(request) or "unknown"
        try:
            body = (await request.json()) or {}
        except Exception:
            return _json_response({"error": "请求体须为 JSON"}, 400)
        raw_key = str(body.get("key", "") or "").strip()
        if not raw_key:
            return _json_response({"error": "请输入 Share Key"}, 400)

        grant = await anyio.to_thread.run_sync(svc.store.lookup_space_key, raw_key)
        if grant is None:
            allowed, retry_after = failed_key_limiter.allow(ip)
            if not allowed:
                r429 = _json_response({"error": f"尝试次数过多，请 {retry_after} 秒后再试"}, 429)
                r429.headers["Retry-After"] = str(retry_after)
                return r429
            return _json_response({"error": "读写码无效或已过期"}, 401)

        await anyio.to_thread.run_sync(svc.store.touch_grant, grant.id)
        await anyio.to_thread.run_sync(
            lambda: svc.store.record_audit(
                actor_role=ROLE_SPACE,
                key_id=grant.id,
                client_ip=ip,
                action="space_login",
                target_path=grant.directory or "/",
                detail="via=code_input",
            )
        )
        resp = _json_response(_space_session_payload(grant))
        _set_space_cookie(resp, request, grant)
        return resp

    async def space_logout(_request: Request) -> Response:
        resp = _json_response({"ok": True})
        resp.delete_cookie(key=SPACE_COOKIE_NAME, path="/")
        return resp

    async def space_session(request: Request) -> Response:
        hdr_key = request.headers.get("x-rdos-share-key", "").strip()
        cookie_val = request.cookies.get(SPACE_COOKIE_NAME, "").strip()
        grant = await anyio.to_thread.run_sync(_lookup_space_from_request_sync, hdr_key, cookie_val)
        if grant is None:
            return _json_response({"authenticated": False})
        return _json_response(_space_session_payload(grant))

    async def space_list(request: Request) -> Response:
        _, auth, err_resp = await _require_space(request)
        if err_resp is not None or auth is None:
            return err_resp  # type: ignore[return-value]
        path = request.query_params.get("path", "")
        cont = request.query_params.get("continuation", "")
        rec = request.query_params.get("recursive", "").lower() in ("1", "true")
        q = request.query_params.get("q", "")
        try:
            res = await anyio.to_thread.run_sync(
                lambda: svc.list_files(auth, path, recursive=rec, max_keys=500, cont_token=cont, query=q)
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
                "preview_kind": "none" if e.is_dir else preview_kind(e.name),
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

    async def space_stat(request: Request) -> Response:
        _, auth, err_resp = await _require_space(request)
        if err_resp is not None or auth is None:
            return err_resp  # type: ignore[return-value]
        key = request.query_params.get("key", "")
        try:
            fi = await anyio.to_thread.run_sync(svc.stat_file, auth, key)
        except ServiceError as exc:
            return _json_response({"error": str(exc)}, _status_for_error(exc))
        return _json_response(
            {
                "name": base_name(fi.path),
                "path": fi.path,
                "size": fi.size,
                "etag": fi.etag,
                "content_type": fi.content_type,
                "sha256": fi.sha256,
                "mtime": fi.mtime.isoformat() if fi.mtime else None,
                "preview_kind": preview_kind(fi.path, fi.content_type),
            }
        )

    async def space_mkdir(request: Request) -> Response:
        _, auth, err_resp = await _require_space(request)
        if err_resp is not None or auth is None:
            return err_resp  # type: ignore[return-value]
        try:
            b = (await request.json()) or {}
        except Exception:
            return _json_response({"error": "请求体须为 JSON"}, 400)
        try:
            created = await anyio.to_thread.run_sync(svc.create_directory, auth, str(b.get("path", "") or ""))
        except ServiceError as exc:
            return _json_response({"error": str(exc)}, _status_for_error(exc))
        return _json_response({"ok": True, "path": created})

    async def space_upload_plan(request: Request) -> Response:
        _, auth, err_resp = await _require_space(request)
        if err_resp is not None or auth is None:
            return err_resp  # type: ignore[return-value]
        try:
            b = (await request.json()) or {}
        except Exception:
            return _json_response({"error": "请求体须为 JSON"}, 400)
        size_bytes = int(b.get("size_bytes", 0) or 0)
        part_size_mb = int(b.get("part_size_mb", 0) or 0)
        # 手机/桌面浏览器超过 64MiB 自动按 16MiB 切片并发直传，支持进度与重试
        if part_size_mb == 0 and size_bytes > (64 << 20):
            part_size_mb = 16
        allow_overwrite = bool(b.get("allow_overwrite", False))
        on_conflict = str(b.get("on_conflict", "rename") or "rename")
        args = PlanUploadArgs(
            directory=str(b.get("directory", "") or ""),
            filename=str(b.get("filename", "") or ""),
            size_bytes=size_bytes,
            expires_minutes=min(int(b.get("expires_minutes", 360) or 360), 1440),
            part_size_mb=part_size_mb,
            content_type=str(b.get("content_type", "") or ""),
            allow_overwrite=allow_overwrite,
            on_conflict="overwrite" if allow_overwrite else on_conflict,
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

    async def space_upload_part_urls(request: Request) -> Response:
        _, auth, err_resp = await _require_space(request)
        if err_resp is not None or auth is None:
            return err_resp  # type: ignore[return-value]
        try:
            b = (await request.json()) or {}
        except Exception:
            return _json_response({"error": "请求体须为 JSON"}, 400)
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

    async def space_upload_complete(request: Request) -> Response:
        _, auth, err_resp = await _require_space(request)
        if err_resp is not None or auth is None:
            return err_resp  # type: ignore[return-value]
        try:
            b = (await request.json()) or {}
        except Exception:
            return _json_response({"error": "请求体须为 JSON"}, 400)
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

    async def space_upload_abort(request: Request) -> Response:
        _, auth, err_resp = await _require_space(request)
        if err_resp is not None or auth is None:
            return err_resp  # type: ignore[return-value]
        try:
            b = (await request.json()) or {}
        except Exception:
            return _json_response({"error": "请求体须为 JSON"}, 400)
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

    async def space_download(request: Request) -> Response:
        grant, auth, err_resp = await _require_space(request)
        if err_resp is not None or auth is None or grant is None:
            return err_resp  # type: ignore[return-value]
        key = request.query_params.get("key", "")
        mode = request.query_params.get("mode", "att")
        try:
            abs_p = svc.abs_file_path(auth, key)
            fi = await anyio.to_thread.run_sync(svc.stat_file, auth, key)
        except ServiceError as exc:
            return _json_response({"error": str(exc)}, _status_for_error(exc))

        allowed = await anyio.to_thread.run_sync(svc.store.consume_download, grant.id)
        if not allowed:
            return _json_response({"error": "读写码已失效"}, 401)

        fname = base_name(abs_p)
        disposition = "inline" if (mode == "inline" and is_safe_inline_preview(fname, fi.content_type)) else "attachment"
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
                actor_role=ROLE_SPACE,
                key_id=grant.id,
                client_ip=auth.client_ip,
                action="space_download",
                target_path=abs_p,
                detail=f"mode={disposition}",
            )
        )
        return RedirectResponse(url=url, status_code=302, headers=_no_store_headers())

    async def space_text_get(request: Request) -> Response:
        _, auth, err_resp = await _require_space(request)
        if err_resp is not None or auth is None:
            return err_resp  # type: ignore[return-value]
        key = request.query_params.get("key", "")
        try:
            content, fi = await anyio.to_thread.run_sync(svc.read_text_file, auth, key)
        except ServiceError as exc:
            return _json_response({"error": str(exc)}, _status_for_error(exc))
        payload: dict[str, Any] = {
            "path": fi.path,
            "name": base_name(fi.path),
            "size": fi.size,
            "sha256": fi.sha256,
            "mtime": fi.mtime.isoformat() if fi.mtime else None,
            "content": content,
        }
        if preview_kind(fi.path, fi.content_type) == "markdown":
            try:
                payload["html"] = await anyio.to_thread.run_sync(render_markdown, content)
            except Exception:
                pass  # 渲染异常时退回纯源码展示
        return _json_response(payload)

    async def space_text_post(request: Request) -> Response:
        _, auth, err_resp = await _require_space(request)
        if err_resp is not None or auth is None:
            return err_resp  # type: ignore[return-value]
        try:
            b = (await request.json()) or {}
        except Exception:
            return _json_response({"error": "请求体须为 JSON"}, 400)
        raw_content = b.get("content")
        if not isinstance(raw_content, str):
            return _json_response({"error": "缺少文本内容 content"}, 400)
        directory = str(b.get("directory", "") or "")
        filename = str(b.get("filename", "") or "").strip()
        allow_overwrite = bool(b.get("allow_overwrite", True))
        ctype = str(b.get("content_type", "text/plain; charset=utf-8") or "text/plain; charset=utf-8")
        try:
            fi = await anyio.to_thread.run_sync(
                lambda: svc.write_text_file(
                    auth,
                    directory,
                    filename,
                    raw_content,
                    content_type=ctype,
                    allow_overwrite=allow_overwrite,
                )
            )
        except ServiceError as exc:
            return _json_response({"error": str(exc)}, _status_for_error(exc))
        return _json_response({"ok": True, "path": fi.path, "size": fi.size, "sha256": fi.sha256})

    async def space_rename(request: Request) -> Response:
        _, auth, err_resp = await _require_space(request)
        if err_resp is not None or auth is None:
            return err_resp  # type: ignore[return-value]
        try:
            b = (await request.json()) or {}
        except Exception:
            return _json_response({"error": "请求体须为 JSON"}, 400)
        src = str(b.get("src", "") or "")
        dst = str(b.get("dst", "") or "")
        allow_overwrite = bool(b.get("allow_overwrite", False))
        try:
            await anyio.to_thread.run_sync(
                lambda: svc.move_file(auth, src, dst, allow_overwrite=allow_overwrite)
            )
        except ServiceError as exc:
            return _json_response({"error": str(exc)}, _status_for_error(exc))
        return _json_response({"ok": True, "path": dst})

    async def space_copy(request: Request) -> Response:
        _, auth, err_resp = await _require_space(request)
        if err_resp is not None or auth is None:
            return err_resp  # type: ignore[return-value]
        try:
            b = (await request.json()) or {}
        except Exception:
            return _json_response({"error": "请求体须为 JSON"}, 400)
        src = str(b.get("src", "") or "")
        dst = str(b.get("dst", "") or "")
        allow_overwrite = bool(b.get("allow_overwrite", False))
        try:
            await anyio.to_thread.run_sync(
                lambda: svc.copy_file(auth, src, dst, allow_overwrite=allow_overwrite)
            )
        except ServiceError as exc:
            return _json_response({"error": str(exc)}, _status_for_error(exc))
        return _json_response({"ok": True, "path": dst})

    async def space_delete(request: Request) -> Response:
        _, auth, err_resp = await _require_space(request)
        if err_resp is not None or auth is None:
            return err_resp  # type: ignore[return-value]
        try:
            b = (await request.json()) or {}
        except Exception:
            return _json_response({"error": "请求体须为 JSON"}, 400)
        files = [str(x) for x in (b.get("files") or []) if str(x).strip()]
        dirs = [str(x) for x in (b.get("dirs") or []) if str(x).strip()]
        try:
            res = await anyio.to_thread.run_sync(
                lambda: svc.batch_delete(auth, files=files, dirs=dirs)
            )
        except ServiceError as exc:
            return _json_response({"error": str(exc)}, _status_for_error(exc))
        return _json_response({"ok": True, **res})

    # ---------- Web 只读分享页 (/s/{token} & /d/{token} & /api/share/{token}/*) ----------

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
                    "preview_kind": preview_kind(fi.path, fi.content_type),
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
                "preview_kind": "none" if e.is_dir else preview_kind(e.name),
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

        allowed = await anyio.to_thread.run_sync(svc.store.consume_download, grant.id)
        if not allowed:
            return _json_response({"error": "该分享链接已达到最大下载次数或已失效"}, 410)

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

    async def share_text(request: Request) -> Response:
        """Markdown 同源预览：复用分享授权/提取码/下载配额，单文件分享强制绑定目标。"""
        token = request.path_params["token"]
        grant = await anyio.to_thread.run_sync(_share_grant, token)
        if grant is None:
            return _json_response({"error": "分享链接无效或已过期"}, 401)
        if not _is_passcode_satisfied(request, svc.cfg.api_key, grant):
            return _json_response({"error": "请先输入提取码解锁"}, 403)
        # 快速路径：刚取到的 grant 显示配额已耗尽时直接拒绝，不必读对象存储；
        # 真正的原子计数仍在成功返回前由 consume_download 完成
        if grant.max_downloads > 0 and grant.download_count >= grant.max_downloads:
            return _json_response({"error": "该分享链接已达到最大下载次数或已失效"}, 410)
        key = request.query_params.get("key", "")
        if grant.is_single_file:
            # 单文件分享只允许读取绑定目标本身，忽略任何入参
            key = base_name(grant.target_file)
        elif not key.strip():
            return _json_response({"error": "key 无效"}, 400)

        auth = _share_auth(grant, _client_ip(request))
        try:
            content, fi = await anyio.to_thread.run_sync(svc.read_text_file, auth, key)
        except ServiceError as exc:
            return _json_response({"error": str(exc)}, _status_for_error(exc))
        if preview_kind(fi.path, fi.content_type) != "markdown":
            return _json_response({"error": "该文件不是 Markdown 文本，无法在线预览"}, 400)

        # 读取、校验、渲染全部成功后才原子扣次与审计，避免渲染失败也消耗下载次数
        try:
            md_html = await anyio.to_thread.run_sync(render_markdown, content)
        except Exception as exc:
            return _json_response({"error": f"Markdown 渲染失败: {exc}"}, 500)

        allowed = await anyio.to_thread.run_sync(svc.store.consume_download, grant.id)
        if not allowed:
            return _json_response({"error": "该分享链接已达到最大下载次数或已失效"}, 410)

        abs_p = grant.target_file if grant.is_single_file else svc.abs_file_path(auth, key)
        await anyio.to_thread.run_sync(
            lambda: svc.store.record_audit(
                actor_role=ROLE_SHARE,
                key_id=grant.id,
                client_ip=auth.client_ip,
                action="share_download",
                target_path=abs_p,
                detail="mode=md_preview",
            )
        )
        # 只读弹层仅返回 UI 真正需要的字段（源码内容不下发）
        return _json_response(
            {
                "name": base_name(fi.path),
                "size": fi.size,
                "mtime": fi.mtime.isoformat() if fi.mtime else None,
                "html": md_html,
            }
        )

    async def direct_short_download(request: Request) -> Response:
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
        Route("/k/{key:str}", space_quick_entry, methods=["GET"]),
        Route("/healthz", healthz, methods=["GET"]),
        Route("/readyz", readyz, methods=["GET"]),
        # Space (Send Anywhere Read/Write Workspace)
        Route("/api/space/auth", space_auth, methods=["POST"]),
        Route("/api/space/logout", space_logout, methods=["POST"]),
        Route("/api/space/session", space_session, methods=["GET"]),
        Route("/api/space/list", space_list, methods=["GET"]),
        Route("/api/space/stat", space_stat, methods=["GET"]),
        Route("/api/space/mkdir", space_mkdir, methods=["POST"]),
        Route("/api/space/upload/plan", space_upload_plan, methods=["POST"]),
        Route("/api/space/upload/part-urls", space_upload_part_urls, methods=["POST"]),
        Route("/api/space/upload/complete", space_upload_complete, methods=["POST"]),
        Route("/api/space/upload/abort", space_upload_abort, methods=["POST"]),
        Route("/api/space/download", space_download, methods=["GET"]),
        Route("/api/space/text", space_text_get, methods=["GET"]),
        Route("/api/space/text", space_text_post, methods=["POST"]),
        Route("/api/space/rename", space_rename, methods=["POST"]),
        Route("/api/space/copy", space_copy, methods=["POST"]),
        Route("/api/space/delete", space_delete, methods=["POST"]),
        # Legacy/Read-only Share & Drop
        Route("/s/{token:str}", share_page, methods=["GET"]),
        Route("/d/{token:str}", direct_short_download, methods=["GET"]),
        Route("/api/share/{token:str}/unlock", share_unlock, methods=["POST"]),
        Route("/api/share/{token:str}/meta", share_meta, methods=["GET"]),
        Route("/api/share/{token:str}/list", share_list, methods=["GET"]),
        Route("/api/share/{token:str}/download", share_download, methods=["GET"]),
        Route("/api/share/{token:str}/text", share_text, methods=["GET"]),
        Route("/u/{token:str}", drop_page, methods=["GET"]),
        Route("/api/drop/{token:str}/unlock", drop_unlock, methods=["POST"]),
        Route("/api/drop/{token:str}/meta", drop_meta, methods=["GET"]),
        Route("/api/drop/{token:str}/list", drop_list, methods=["GET"]),
        Route("/api/drop/{token:str}/plan", drop_plan, methods=["POST"]),
        Route("/api/drop/{token:str}/part-urls", drop_part_urls, methods=["POST"]),
        Route("/api/drop/{token:str}/complete", drop_complete, methods=["POST"]),
        Route("/api/drop/{token:str}/abort", drop_abort, methods=["POST"]),
    ]
