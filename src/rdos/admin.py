"""Web 管理控制台 (/admin 与 /api/admin/*)：仅允许主 API Key 登录，提供全桶目录/文件、有效期、Upload Key 与 Share Link 治理。"""

from __future__ import annotations

import hashlib
import logging
import hmac
import math
import secrets
import shlex
from datetime import datetime, timedelta, timezone
from importlib import resources
from typing import Any
from urllib.parse import urlparse

import anyio
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.routing import Route

from . import __version__
from .auth import ROLE_POWER, AuthInfo, SlidingWindowRateLimiter, extract_bearer, extract_client_ip
from .markdown import render_markdown
from .objectstore import ObjectNotFoundError
from .paths import (
    base_name,
    content_disposition,
    dir_name,
    is_safe_inline_preview,
    preview_kind,
)
from .service import (
    MAX_OBJECT_EXPIRY_DAYS,
    ConflictError,
    NotFoundError,
    PermissionDeniedError,
    PlanUploadArgs,
    QuotaExceededError,
    Service,
    ServiceError,
    ValidationError,
)
from .store import (
    KIND_DROP,
    KIND_SHARE,
    KIND_SPACE,
    KIND_UPLOAD,
    Grant,
    hash_secret,
)

ADMIN_COOKIE_NAME = "rdos_admin_sess"
ADMIN_DOWNLOAD_TTL_SECONDS = 3600
DEFAULT_ADMIN_SESSION_HOURS = 12
MAX_ADMIN_SESSION_HOURS = 168  # 7 days

_ADMIN_HTML_CSP = (
    "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
    "img-src 'self' data: blob: https: http:; media-src 'self' blob: https: http:; "
    "frame-src 'self' https: http:; connect-src 'self' https: http:; "
    "manifest-src 'self' data:; frame-ancestors 'none'; base-uri 'none'"
)


def _load_admin_html() -> str:
    return resources.files("rdos.static").joinpath("admin.html").read_text(encoding="utf-8")


def _no_store_headers() -> dict[str, str]:
    return {
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
    }


def _html_response(html: str) -> HTMLResponse:
    headers = _no_store_headers()
    headers["X-Frame-Options"] = "DENY"
    headers["Content-Security-Policy"] = _ADMIN_HTML_CSP
    return HTMLResponse(html, headers=headers)


def _json_response(data: Any, status_code: int = 200) -> JSONResponse:
    return JSONResponse(data, status_code=status_code, headers=_no_store_headers())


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


def _parse_iso_dt(raw: Any) -> datetime | None:
    if raw is None:
        return None
    s = str(raw).strip()
    if not s:
        return None
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError as exc:
        raise ValidationError(f"时间格式无效: {raw!r}") from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return dt


def _opt_int_field(body: dict[str, Any], key: str) -> int | None:
    if key not in body or body[key] is None or body[key] == "":
        return None
    val = body[key]
    if isinstance(val, bool):
        raise ValidationError(f"{key} 必须为整数")
    try:
        return int(val)
    except (TypeError, ValueError) as exc:
        raise ValidationError(f"{key} 必须为整数") from exc


def _int_or_default(body: dict[str, Any], key: str, default: int = 0) -> int:
    v = _opt_int_field(body, key)
    return default if v is None else v


def _serialize_grant(g: Grant, now: datetime) -> dict[str, Any]:
    if g.revoked_at is not None:
        status = "revoked"
        rem = 0
    elif g.expires_at <= now:
        status = "expired"
        rem = 0
    else:
        status = "active"
        rem = max(0, int((g.expires_at - now).total_seconds()))

    if g.kind == KIND_SPACE:
        masked = g.key_hint or f"skey_{g.id}"
    elif g.kind == KIND_UPLOAD:
        masked = f"ukey_{g.id}_***"
    elif g.kind == KIND_SHARE:
        masked = f"share_{g.id}_***"
    else:
        masked = f"drop_{g.id}_***"

    return {
        "id": g.id,
        "kind": g.kind,
        "status": status,
        "masked_token": masked,
        "key_hint": g.key_hint,
        "directory": g.directory,
        "target_file": g.target_file,
        "is_single_file": g.is_single_file,
        "note": g.note,
        "has_passcode": g.has_passcode,
        "blind": g.blind,
        "max_size_mb": g.max_size_mb,
        "max_total_mb": g.max_total_mb,
        "max_files": g.max_files,
        "max_downloads": g.max_downloads,
        "download_count": g.download_count,
        "upload_count": g.upload_count,
        "uploaded_bytes": g.uploaded_bytes,
        "created_at": g.created_at.isoformat(),
        "expires_at": g.expires_at.isoformat(),
        "last_used_at": g.last_used_at.isoformat() if g.last_used_at else None,
        "revoked_at": g.revoked_at.isoformat() if g.revoked_at else None,
        "remaining_seconds": rem,
    }


def _admin_cookie_sig(api_key: str, api_key_hash: str, exp_ts: int, nonce: str) -> str:
    msg = f"admin:v1:{exp_ts}:{nonce}:{api_key_hash}".encode("utf-8")
    return hmac.new(api_key.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def build_admin_routes(svc: Service) -> list[Route]:
    admin_html = _load_admin_html()
    api_key_hash = hash_secret(svc.cfg.api_key)
    public_host = (urlparse(svc.cfg.public_url).netloc or "").lower()
    # 管理端登录接口独立防爆破限流：单 IP 每分钟最多 10 次登录请求
    login_limiter = SlidingWindowRateLimiter(max_per_minute=10)
    # 全局兜底：防止反代信任 X-Forwarded-For 时被伪造来源绕过单 IP 限流
    global_login_limiter = SlidingWindowRateLimiter(max_per_minute=60)

    def _safe_audit(**kw: Any) -> None:
        """审计写库失败只告警，不影响主流程响应。"""
        try:
            svc.store.record_audit(**kw)
        except Exception:
            logging.getLogger("rdos").warning("admin audit write failed: %s", kw.get("action"))

    def _client_ip(request: Request) -> str:
        host = request.client.host if request.client else ""
        return extract_client_ip(request.headers, host, trust_proxy=svc.cfg.trust_proxy)

    def _is_https_request(request: Request) -> bool:
        if request.url.scheme == "https":
            return True
        if svc.cfg.trust_proxy and request.headers.get("x-forwarded-proto", "").lower() == "https":
            return True
        return False

    def _now_unix() -> int:
        return int(svc.now().timestamp())

    def _verify_cookie(cookie_val: str) -> int | None:
        if not cookie_val:
            return None
        parts = cookie_val.split(".", 2)
        if len(parts) != 3:
            return None
        exp_s, nonce, sig = parts
        if not exp_s.isdigit() or len(nonce) < 8 or not sig:
            return None
        exp_ts = int(exp_s)
        if exp_ts <= _now_unix():
            return None
        expected = _admin_cookie_sig(svc.cfg.api_key, api_key_hash, exp_ts, nonce)
        if not hmac.compare_digest(sig, expected):
            return None
        # 服务端会话登记：登出/吊销后立即失效
        if not svc.store.admin_session_valid(nonce):
            return None
        return exp_ts

    def _is_csrf_safe(request: Request) -> bool:
        if request.headers.get("sec-fetch-site", "").lower() == "cross-site":
            return False
        ctype = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        if ctype in ("application/x-www-form-urlencoded", "multipart/form-data", "text/plain"):
            return False
        origin = request.headers.get("origin", "").strip()
        if origin:
            origin_netloc = (urlparse(origin).netloc or "").lower()
            allowed_hosts = {
                (request.headers.get("host", "") or "").lower(),
                (request.url.netloc or "").lower(),
                public_host,
            }
            if svc.cfg.trust_proxy:
                xfh = (request.headers.get("x-forwarded-host", "") or "").split(",", 1)[0].strip().lower()
                if xfh:
                    allowed_hosts.add(xfh)
            if not origin_netloc or origin_netloc not in allowed_hosts:
                return False
        return True

    async def _authenticate_admin(request: Request) -> tuple[AuthInfo | None, int | None, Response | None]:
        """严格仅接受主 API Key（Bearer 头或已签发管理会话 Cookie），拒绝一切受限 key / 分享码。"""
        ip = _client_ip(request)
        raw_auth = request.headers.get("authorization", "").strip()
        if raw_auth:
            if raw_auth.lower().startswith("bearer"):
                bearer = extract_bearer(raw_auth)
                if bearer and hmac.compare_digest(hash_secret(bearer), api_key_hash):
                    return AuthInfo(role=ROLE_POWER, scope="", key_id="power", client_ip=ip), None, None
                return (
                    None,
                    None,
                    _json_response({"error": "未授权：管理端仅允许使用主 API Key 访问"}, 401),
                )
            # 非 Bearer 头（如前置网关/SSO 注入的 Basic 头）允许继续检查管理会话 Cookie

        cookie_val = request.cookies.get(ADMIN_COOKIE_NAME, "").strip()
        exp_ts = await anyio.to_thread.run_sync(_verify_cookie, cookie_val)
        if exp_ts is not None:
            if request.method in ("POST", "PUT", "PATCH", "DELETE") and not _is_csrf_safe(request):
                return None, None, _json_response({"error": "跨站请求已被拦截 (CSRF)"}, 403)
            return AuthInfo(role=ROLE_POWER, scope="", key_id="admin_web", client_ip=ip), exp_ts, None

        return (
            None,
            None,
            _json_response(
                {
                    "error": "未登录或管理会话已过期，请使用主 API Key 登录"
                    + ("（检测到非主 Key 的 Authorization 头，请检查代理配置）" if raw_auth else "")
                },
                401,
            ),
        )

    def _session_payload(*, authenticated: bool, exp_ts: int | None = None) -> dict[str, Any]:
        if not authenticated:
            return {"authenticated": False, "version": __version__}
        now_u = _now_unix()
        rem = max(0, exp_ts - now_u) if exp_ts is not None else 0
        exp_iso = datetime.fromtimestamp(exp_ts, tz=timezone.utc).isoformat() if exp_ts is not None else None
        return {
            "authenticated": True,
            "version": __version__,
            "expires_at": exp_iso,
            "remaining_seconds": rem,
            "public_url": svc.cfg.public_url,
            "bucket": svc.cfg.bucket,
            "region": svc.cfg.region,
            "root_prefix": svc.cfg.root_prefix,
            "inline_max_bytes": svc.cfg.inline_text_max_bytes,
            "auto_abort_orphan_uploads": svc.cfg.auto_abort_orphan_uploads,
        }

    # ==================== 页面与会话 ====================

    async def admin_page(_request: Request) -> Response:
        return _html_response(admin_html)

    async def admin_auth(request: Request) -> Response:
        ip = _client_ip(request) or "unknown"
        # 先做 CSRF 校验，避免跨站垃圾请求消耗合法管理员的限流配额
        if not _is_csrf_safe(request):
            return _json_response({"error": "跨站请求已被拦截 (CSRF)"}, 403)

        allowed, retry_after = login_limiter.allow(ip)
        if allowed:
            allowed, retry_after = global_login_limiter.allow("*")
        if not allowed:
            r429 = _json_response({"error": f"登录尝试过于频繁，请 {retry_after} 秒后再试"}, 429)
            r429.headers["Retry-After"] = str(retry_after)
            return r429

        try:
            body = (await request.json()) or {}
        except Exception:
            return _json_response({"error": "请求体须为 JSON"}, 400)
        if not isinstance(body, dict):
            return _json_response({"error": "请求体须为 JSON 对象"}, 400)

        candidate = str(body.get("api_key", "") or "").strip()
        if not candidate:
            return _json_response({"error": "请输入主 API Key"}, 400)

        if not hmac.compare_digest(hash_secret(candidate), api_key_hash):
            await anyio.to_thread.run_sync(
                lambda: _safe_audit(
                    actor_role="anon",
                    key_id="admin_login",
                    client_ip=ip,
                    action="admin_login_failed",
                    target_path="/admin",
                    detail="invalid_api_key",
                    ok=False,
                )
            )
            return _json_response(
                {"error": "API Key 不正确（管理端仅允许使用服务主 API Key 登录）"},
                401,
            )

        try:
            ttl_hours = _int_or_default(body, "ttl_hours", DEFAULT_ADMIN_SESSION_HOURS)
        except ValidationError as exc:
            return _json_response({"error": str(exc)}, 400)
        ttl_hours = max(1, min(ttl_hours, MAX_ADMIN_SESSION_HOURS))
        ttl_sec = ttl_hours * 3600
        exp_ts = _now_unix() + ttl_sec
        nonce = secrets.token_hex(12)
        sig = _admin_cookie_sig(svc.cfg.api_key, api_key_hash, exp_ts, nonce)
        await anyio.to_thread.run_sync(
            svc.store.create_admin_session, nonce, datetime.fromtimestamp(exp_ts, tz=timezone.utc)
        )

        await anyio.to_thread.run_sync(
            lambda: _safe_audit(
                actor_role=ROLE_POWER,
                key_id="admin_web",
                client_ip=ip,
                action="admin_login",
                target_path="/admin",
                detail=f"ttl_hours={ttl_hours}",
            )
        )

        resp = _json_response(_session_payload(authenticated=True, exp_ts=exp_ts))
        resp.set_cookie(
            key=ADMIN_COOKIE_NAME,
            value=f"{exp_ts}.{nonce}.{sig}",
            max_age=ttl_sec,
            httponly=True,
            samesite="lax",
            secure=_is_https_request(request),
            path="/api/admin",
        )
        return resp

    async def admin_logout(request: Request) -> Response:
        if not _is_csrf_safe(request):
            return _json_response({"error": "跨站请求已被拦截 (CSRF)"}, 403)
        ip = _client_ip(request)
        cookie_val = request.cookies.get(ADMIN_COOKIE_NAME, "").strip()
        exp_ts = await anyio.to_thread.run_sync(_verify_cookie, cookie_val)
        if exp_ts is not None:
            await anyio.to_thread.run_sync(svc.store.revoke_admin_session, cookie_val.split(".")[1])
            await anyio.to_thread.run_sync(
                lambda: _safe_audit(
                    actor_role=ROLE_POWER,
                    key_id="admin_web",
                    client_ip=ip,
                    action="admin_logout",
                    target_path="/admin",
                )
            )
        resp = _json_response({"ok": True})
        resp.delete_cookie(key=ADMIN_COOKIE_NAME, path="/api/admin")
        return resp

    async def admin_session(request: Request) -> Response:
        raw_auth = request.headers.get("authorization", "").strip()
        if raw_auth:
            if raw_auth.lower().startswith("bearer"):
                bearer = extract_bearer(raw_auth)
                if bearer and hmac.compare_digest(hash_secret(bearer), api_key_hash):
                    return _json_response(_session_payload(authenticated=True, exp_ts=None))
                return _json_response({"error": "未授权：管理端仅允许使用主 API Key 访问"}, 401)
            # 非 Bearer 头回落检查 Cookie

        cookie_val = request.cookies.get(ADMIN_COOKIE_NAME, "").strip()
        exp_ts = await anyio.to_thread.run_sync(_verify_cookie, cookie_val)
        if exp_ts is None:
            return _json_response(_session_payload(authenticated=False))
        return _json_response(_session_payload(authenticated=True, exp_ts=exp_ts))

    async def admin_overview(request: Request) -> Response:
        auth, _, err = await _authenticate_admin(request)
        if err is not None or auth is None:
            return err  # type: ignore[return-value]

        def _gather() -> dict[str, Any]:
            now = svc.now()
            objs, total_b, trunc = svc.storage_usage(auth)
            grants = svc.list_all_grants(auth)
            by_kind: dict[str, dict[str, int]] = {
                k: {"active": 0, "expired": 0, "revoked": 0, "total": 0}
                for k in (KIND_UPLOAD, KIND_SHARE, KIND_SPACE, KIND_DROP)
            }
            active_total = 0
            grants_24h = 0
            horizon_24h = now + timedelta(hours=24)
            for g in grants:
                bucket_stat = by_kind.setdefault(g.kind, {"active": 0, "expired": 0, "revoked": 0, "total": 0})
                bucket_stat["total"] += 1
                if g.revoked_at is not None:
                    bucket_stat["revoked"] += 1
                elif g.expires_at <= now:
                    bucket_stat["expired"] += 1
                else:
                    bucket_stat["active"] += 1
                    active_total += 1
                    if g.expires_at <= horizon_24h:
                        grants_24h += 1

            exp_objs = svc.list_object_expiries(auth, limit=2000)
            due_now = sum(1 for x in exp_objs if x.expires_at <= now)
            within_24h = sum(1 for x in exp_objs if now < x.expires_at <= horizon_24h)
            mpus = svc.list_pending_uploads(auth, "")
            return {
                "storage": {"objects": objs, "bytes": total_b, "truncated": trunc},
                "grants": {
                    "active_total": active_total,
                    "expiring_24h": grants_24h,
                    "total": len(grants),
                    "by_kind": by_kind,
                },
                "expiries": {
                    "total": len(exp_objs),
                    "due_now": due_now,
                    "within_24h": within_24h,
                },
                "pending_uploads": len(mpus),
            }

        try:
            data = await anyio.to_thread.run_sync(_gather)
        except ServiceError as exc:
            return _json_response({"error": str(exc)}, _status_for_error(exc))
        return _json_response(data)

    # ==================== 目录与文件管理 ====================

    async def admin_files(request: Request) -> Response:
        auth, _, err = await _authenticate_admin(request)
        if err is not None or auth is None:
            return err  # type: ignore[return-value]

        path = request.query_params.get("path", "")
        cont = request.query_params.get("continuation", "")
        rec = request.query_params.get("recursive", "").lower() in ("1", "true")
        q = request.query_params.get("q", "")
        try:
            max_keys = int(request.query_params.get("max_keys", "500") or "500")
        except ValueError:
            max_keys = 500

        def _list_with_expiries() -> dict[str, Any]:
            now = svc.now()
            res = svc.list_files(
                auth,
                path,
                recursive=rec,
                max_keys=max_keys,
                cont_token=cont,
                query=q,
            )
            file_paths = [e.path for e in res.entries if not e.is_dir]
            exp_map = svc.store.get_expiries_for_paths(file_paths)
            items: list[dict[str, Any]] = []
            for e in res.entries:
                exp_obj = None if e.is_dir else exp_map.get(e.path)
                exp_iso = exp_obj.expires_at.isoformat() if exp_obj else None
                exp_rem = int((exp_obj.expires_at - now).total_seconds()) if exp_obj else None
                items.append(
                    {
                        "name": e.name,
                        "path": e.path,
                        "is_dir": e.is_dir,
                        "size": e.size,
                        "mtime": e.mtime.isoformat() if e.mtime else None,
                        "preview_kind": "none" if e.is_dir else preview_kind(e.name),
                        "expires_at": exp_iso,
                        "expiry_remaining_seconds": exp_rem,
                    }
                )
            return {
                "path": res.path,
                "entries": items,
                "truncated": res.truncated,
                "next_token": res.next_token,
            }

        try:
            payload = await anyio.to_thread.run_sync(_list_with_expiries)
        except ServiceError as exc:
            return _json_response({"error": str(exc)}, _status_for_error(exc))
        return _json_response(payload)

    async def admin_stat(request: Request) -> Response:
        auth, _, err = await _authenticate_admin(request)
        if err is not None or auth is None:
            return err  # type: ignore[return-value]
        key = request.query_params.get("key", "")

        def _stat_full() -> dict[str, Any]:
            now = svc.now()
            fi = svc.stat_file(auth, key)
            exp = svc.store.get_expiry(fi.path)
            active_grants = svc.store.list_all_grants(status="active")
            related: list[dict[str, Any]] = []
            for g in active_grants:
                if g.is_single_file:
                    if g.target_file == fi.path:
                        related.append(_serialize_grant(g, now))
                elif not g.directory or fi.path.startswith(g.directory + "/"):
                    related.append(_serialize_grant(g, now))
            return {
                "name": base_name(fi.path),
                "path": fi.path,
                "size": fi.size,
                "etag": fi.etag,
                "content_type": fi.content_type,
                "sha256": fi.sha256,
                "metadata": fi.metadata,
                "mtime": fi.mtime.isoformat() if fi.mtime else None,
                "preview_kind": preview_kind(fi.path, fi.content_type),
                "expires_at": exp.expires_at.isoformat() if exp else None,
                "expiry_created_at": exp.created_at.isoformat() if exp else None,
                "expiry_remaining_seconds": int((exp.expires_at - now).total_seconds()) if exp else None,
                "related_grants": related,
            }

        try:
            data = await anyio.to_thread.run_sync(_stat_full)
        except ServiceError as exc:
            return _json_response({"error": str(exc)}, _status_for_error(exc))
        return _json_response(data)

    async def admin_mkdir(request: Request) -> Response:
        auth, _, err = await _authenticate_admin(request)
        if err is not None or auth is None:
            return err  # type: ignore[return-value]
        try:
            b = (await request.json()) or {}
        except Exception:
            return _json_response({"error": "请求体须为 JSON"}, 400)
        try:
            created = await anyio.to_thread.run_sync(
                svc.create_directory, auth, str(b.get("path", "") or "")
            )
        except ServiceError as exc:
            return _json_response({"error": str(exc)}, _status_for_error(exc))
        return _json_response({"ok": True, "path": created})

    async def admin_upload_plan(request: Request) -> Response:
        auth, _, err = await _authenticate_admin(request)
        if err is not None or auth is None:
            return err  # type: ignore[return-value]
        try:
            b = (await request.json()) or {}
        except Exception:
            return _json_response({"error": "请求体须为 JSON"}, 400)

        try:
            size_bytes = _int_or_default(b, "size_bytes", 0)
            part_size_mb = _int_or_default(b, "part_size_mb", 0)
            retain_days = _int_or_default(b, "retain_days", 0)
            ttl_minutes = _int_or_default(b, "ttl_minutes", 0)
            custom_exp = _parse_iso_dt(b.get("expires_at"))
        except ValidationError as exc:
            return _json_response({"error": str(exc)}, 400)

        if part_size_mb == 0 and size_bytes > (64 << 20):
            part_size_mb = 16
        allow_overwrite = bool(b.get("allow_overwrite", False))
        on_conflict = str(b.get("on_conflict", "rename") or "rename")
        args = PlanUploadArgs(
            directory=str(b.get("directory", "") or ""),
            filename=str(b.get("filename", "") or ""),
            size_bytes=size_bytes,
            expires_minutes=min(_int_or_default(b, "expires_minutes", 360) or 360, 1440),
            part_size_mb=part_size_mb,
            content_type=str(b.get("content_type", "") or ""),
            allow_overwrite=allow_overwrite,
            on_conflict="overwrite" if allow_overwrite else on_conflict,
            sha256=str(b.get("sha256", "") or ""),
            retain_days=retain_days if (custom_exp is None and ttl_minutes <= 0) else 0,
        )

        def _plan() -> dict[str, Any]:
            now = svc.now()
            target_exp: datetime | None = custom_exp
            if target_exp is None and ttl_minutes > 0:
                target_exp = now + timedelta(minutes=ttl_minutes)
            if target_exp is not None and target_exp <= now:
                raise ValidationError("文件有效期必须晚于当前时间")
            if target_exp is not None and target_exp > now + timedelta(days=MAX_OBJECT_EXPIRY_DAYS):
                raise ValidationError(f"文件有效期最长不超过 {MAX_OBJECT_EXPIRY_DAYS} 天")

            plan = svc.plan_upload(auth, args)
            if target_exp is not None:
                svc.store.schedule_expiry(plan.path, target_exp)
            return {
                "mode": plan.mode,
                "path": plan.path,
                "url": plan.url,
                "upload_id": plan.upload_id,
                "part_size": plan.part_size,
                "part_count": plan.part_count,
                "part_urls": plan.part_urls,
                "required_headers": plan.required_headers,
                "expires_at": plan.expires_at.isoformat(),
                "object_expires_at": target_exp.isoformat() if target_exp else None,
            }

        try:
            payload = await anyio.to_thread.run_sync(_plan)
        except ServiceError as exc:
            return _json_response({"error": str(exc)}, _status_for_error(exc))
        return _json_response(payload)

    async def admin_upload_part_urls(request: Request) -> Response:
        auth, _, err = await _authenticate_admin(request)
        if err is not None or auth is None:
            return err  # type: ignore[return-value]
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
        except (ValueError, TypeError):
            return _json_response({"error": "part_numbers 须为整数数组"}, 400)
        except ServiceError as exc:
            return _json_response({"error": str(exc)}, _status_for_error(exc))
        return _json_response({"parts": [{"part": p.part, "url": p.url} for p in parts]})

    async def admin_upload_complete(request: Request) -> Response:
        auth, _, err = await _authenticate_admin(request)
        if err is not None or auth is None:
            return err  # type: ignore[return-value]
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

    async def admin_upload_abort(request: Request) -> Response:
        auth, _, err = await _authenticate_admin(request)
        if err is not None or auth is None:
            return err  # type: ignore[return-value]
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

    async def admin_download(request: Request) -> Response:
        auth, _, err = await _authenticate_admin(request)
        if err is not None or auth is None:
            return err  # type: ignore[return-value]
        key = request.query_params.get("key", "")
        mode = request.query_params.get("mode", "att")
        try:
            abs_p = svc.abs_file_path(auth, key)
            fi = await anyio.to_thread.run_sync(svc.stat_file, auth, key)
        except ServiceError as exc:
            return _json_response({"error": str(exc)}, _status_for_error(exc))

        fname = base_name(abs_p)
        disposition = (
            "inline"
            if (mode == "inline" and is_safe_inline_preview(fname, fi.content_type))
            else "attachment"
        )
        try:
            url = await anyio.to_thread.run_sync(
                lambda: svc.os.presign_get(
                    abs_p,
                    ADMIN_DOWNLOAD_TTL_SECONDS,
                    content_disposition=content_disposition(fname, disposition),
                )
            )
        except Exception as exc:
            return _json_response({"error": str(exc)}, 500)

        await anyio.to_thread.run_sync(
            lambda: _safe_audit(
                actor_role=ROLE_POWER,
                key_id=auth.key_id or "admin_web",
                client_ip=auth.client_ip,
                action="admin_download",
                target_path=abs_p,
                detail=f"mode={disposition}",
            )
        )
        return RedirectResponse(url=url, status_code=302, headers=_no_store_headers())

    async def admin_presign_download(request: Request) -> Response:
        auth, _, err = await _authenticate_admin(request)
        if err is not None or auth is None:
            return err  # type: ignore[return-value]
        try:
            b = (await request.json()) or {}
        except Exception:
            return _json_response({"error": "请求体须为 JSON"}, 400)

        try:
            expires_minutes = _int_or_default(b, "expires_minutes", 360)
        except ValidationError as exc:
            return _json_response({"error": str(exc)}, 400)
        as_attachment = bool(b.get("as_attachment", True))

        raw_paths = b.get("paths")
        if isinstance(raw_paths, list) and raw_paths:
            paths = [str(p) for p in raw_paths if str(p).strip()]
            try:
                items = await anyio.to_thread.run_sync(
                    lambda: svc.batch_download_urls(
                        auth,
                        paths,
                        expires_minutes=expires_minutes,
                        as_attachment=as_attachment,
                    )
                )
            except ServiceError as exc:
                return _json_response({"error": str(exc)}, _status_for_error(exc))
            return _json_response({"items": items})

        single_path = str(b.get("path", "") or "").strip()
        filename = str(b.get("filename", "") or "").strip()
        try:
            url, exp = await anyio.to_thread.run_sync(
                lambda: svc.get_download_url(
                    auth,
                    single_path,
                    expires_minutes=expires_minutes,
                    as_attachment=as_attachment,
                    filename=filename,
                )
            )
        except ServiceError as exc:
            return _json_response({"error": str(exc)}, _status_for_error(exc))
        return _json_response({"path": single_path, "url": url, "expires_at": exp.isoformat()})

    async def admin_text_get(request: Request) -> Response:
        auth, _, err = await _authenticate_admin(request)
        if err is not None or auth is None:
            return err  # type: ignore[return-value]
        key = request.query_params.get("key", "")
        try:
            content, fi = await anyio.to_thread.run_sync(svc.read_text_file, auth, key)
            exp = await anyio.to_thread.run_sync(svc.store.get_expiry, fi.path)
        except ServiceError as exc:
            return _json_response({"error": str(exc)}, _status_for_error(exc))

        payload: dict[str, Any] = {
            "path": fi.path,
            "name": base_name(fi.path),
            "size": fi.size,
            "sha256": fi.sha256,
            "content_type": fi.content_type,
            "mtime": fi.mtime.isoformat() if fi.mtime else None,
            "expires_at": exp.expires_at.isoformat() if exp else None,
            "content": content,
        }
        if preview_kind(fi.path, fi.content_type) == "markdown":
            try:
                payload["html"] = await anyio.to_thread.run_sync(render_markdown, content)
            except Exception:
                pass
        return _json_response(payload)

    async def admin_text_post(request: Request) -> Response:
        auth, _, err = await _authenticate_admin(request)
        if err is not None or auth is None:
            return err  # type: ignore[return-value]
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
            retain_days = _int_or_default(b, "retain_days", 0)
            ttl_minutes = _int_or_default(b, "ttl_minutes", 0)
            custom_exp = _parse_iso_dt(b.get("expires_at"))
        except ValidationError as exc:
            return _json_response({"error": str(exc)}, 400)
        preserve_expiry = bool(b.get("preserve_expiry", True))

        def _write() -> dict[str, Any]:
            now = svc.now()
            prior_exp = None
            try:
                cand_abs = svc.abs_file_path(
                    auth, f"{directory.strip('/')}/{filename}" if directory.strip("/") else filename
                )
            except ServiceError:
                cand_abs = ""
            if cand_abs:
                existed = svc.os.exists(cand_abs)
                if not existed:
                    # 目标原本不存在：清除可能残留的幽灵有效期，避免新文件被误继承后删除
                    svc.store.clear_expiry(cand_abs)
                elif preserve_expiry and custom_exp is None and ttl_minutes <= 0 and retain_days <= 0:
                    cur = svc.store.get_expiry(cand_abs)
                    # 仅当原文件存在且有效期尚未到期时才保留
                    if cur is not None and cur.expires_at > now:
                        prior_exp = cur

            target_exp: datetime | None = custom_exp
            if target_exp is None and ttl_minutes > 0:
                target_exp = now + timedelta(minutes=ttl_minutes)
            if target_exp is not None and target_exp <= now:
                raise ValidationError("到期时间必须晚于当前时间")

            fi = svc.write_text_file(
                auth,
                directory,
                filename,
                raw_content,
                content_type=ctype,
                allow_overwrite=allow_overwrite,
                retain_days=retain_days if target_exp is None else 0,
            )
            if target_exp is not None:
                svc.store.schedule_expiry(fi.path, target_exp)
                final_exp = target_exp
            elif b.get("clear_expiry") is True:
                svc.store.clear_expiry(fi.path)
                final_exp = None
            elif prior_exp is not None and retain_days <= 0:
                # 在线编辑已有带有效期的文本文件时，默认保留其原定到期时间而不意外抹除
                svc.store.schedule_expiry(fi.path, prior_exp.expires_at)
                final_exp = prior_exp.expires_at
            else:
                cur = svc.store.get_expiry(fi.path)
                final_exp = cur.expires_at if cur else None

            return {
                "ok": True,
                "path": fi.path,
                "size": fi.size,
                "sha256": fi.sha256,
                "expires_at": final_exp.isoformat() if final_exp else None,
            }

        try:
            res = await anyio.to_thread.run_sync(_write)
        except ServiceError as exc:
            return _json_response({"error": str(exc)}, _status_for_error(exc))
        return _json_response(res)

    async def admin_move(request: Request) -> Response:
        auth, _, err = await _authenticate_admin(request)
        if err is not None or auth is None:
            return err  # type: ignore[return-value]
        try:
            b = (await request.json()) or {}
        except Exception:
            return _json_response({"error": "请求体须为 JSON"}, 400)
        src = str(b.get("src", "") or "")
        dst = str(b.get("dst", "") or "")
        is_dir = bool(b.get("is_dir", False))
        allow_overwrite = bool(b.get("allow_overwrite", False))
        try:
            if is_dir:
                moved = await anyio.to_thread.run_sync(
                    lambda: svc.move_directory(auth, src, dst, allow_overwrite=allow_overwrite)
                )
                return _json_response({"ok": True, "path": dst.strip("/"), "moved_objects": moved})
            await anyio.to_thread.run_sync(
                lambda: svc.move_file(auth, src, dst, allow_overwrite=allow_overwrite)
            )
            return _json_response({"ok": True, "path": dst.strip("/")})
        except ServiceError as exc:
            return _json_response({"error": str(exc)}, _status_for_error(exc))

    async def admin_copy(request: Request) -> Response:
        auth, _, err = await _authenticate_admin(request)
        if err is not None or auth is None:
            return err  # type: ignore[return-value]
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
        return _json_response({"ok": True, "path": dst.strip("/")})

    async def admin_delete(request: Request) -> Response:
        auth, _, err = await _authenticate_admin(request)
        if err is not None or auth is None:
            return err  # type: ignore[return-value]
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

    # ==================== 有效期管理 (Expiring Objects & Janitor) ====================

    async def admin_expiries_list(request: Request) -> Response:
        auth, _, err = await _authenticate_admin(request)
        if err is not None or auth is None:
            return err  # type: ignore[return-value]
        directory = request.query_params.get("directory", "")
        q = request.query_params.get("q", "").strip().lower()
        status_filter = request.query_params.get("status", "all")
        try:
            limit = int(request.query_params.get("limit", "500") or "500")
        except ValueError:
            limit = 500
        check_exists = request.query_params.get("check_exists", "1") not in ("0", "false")

        def _load() -> dict[str, Any]:
            now = svc.now()
            rows = svc.list_object_expiries(auth, directory=directory, limit=limit)
            items: list[dict[str, Any]] = []
            for idx, item in enumerate(rows):
                if q and q not in item.object_path.lower():
                    continue
                rem = int((item.expires_at - now).total_seconds())
                is_due = rem <= 0
                if status_filter == "due" and not is_due:
                    continue
                if status_filter == "24h" and not (0 < rem <= 86400):
                    continue
                if status_filter == "scheduled" and is_due:
                    continue

                exists = True
                size: int | None = None
                if check_exists and idx < 200:
                    try:
                        fi = svc.os.head(item.object_path)
                        size = fi.size
                    except ObjectNotFoundError:
                        exists = False
                    except Exception:
                        pass

                items.append(
                    {
                        "path": item.object_path,
                        "name": base_name(item.object_path),
                        "directory": dir_name(item.object_path),
                        "expires_at": item.expires_at.isoformat(),
                        "created_at": item.created_at.isoformat(),
                        "remaining_seconds": rem,
                        "is_due": is_due,
                        "exists": exists,
                        "size": size,
                    }
                )
            return {"items": items, "total": len(items)}

        try:
            payload = await anyio.to_thread.run_sync(_load)
        except ServiceError as exc:
            return _json_response({"error": str(exc)}, _status_for_error(exc))
        return _json_response(payload)

    async def admin_expiries_set(request: Request) -> Response:
        auth, _, err = await _authenticate_admin(request)
        if err is not None or auth is None:
            return err  # type: ignore[return-value]
        try:
            b = (await request.json()) or {}
        except Exception:
            return _json_response({"error": "请求体须为 JSON"}, 400)

        files = [str(x) for x in (b.get("files") or []) if str(x).strip()]
        dirs = [str(x) for x in (b.get("dirs") or []) if x is not None]
        clear = bool(b.get("clear", False))
        allow_root = bool(b.get("allow_root", False))
        try:
            ttl_minutes = _int_or_default(b, "ttl_minutes", 0)
            exp_dt = _parse_iso_dt(b.get("expires_at"))
            res = await anyio.to_thread.run_sync(
                lambda: svc.set_object_expiry(
                    auth,
                    files=files,
                    dirs=dirs,
                    expires_at=exp_dt,
                    ttl_minutes=ttl_minutes,
                    clear=clear,
                    allow_root=allow_root,
                )
            )
        except ServiceError as exc:
            return _json_response({"error": str(exc)}, _status_for_error(exc))
        return _json_response(res)

    async def admin_janitor(request: Request) -> Response:
        auth, _, err = await _authenticate_admin(request)
        if err is not None or auth is None:
            return err  # type: ignore[return-value]

        def _run() -> dict[str, int]:
            stats = svc.run_janitor_once()
            _safe_audit(
                actor_role=ROLE_POWER,
                key_id=auth.key_id or "admin_web",
                client_ip=auth.client_ip,
                action="admin_janitor",
                target_path="/",
                detail=f"deleted={stats['expired_files_deleted']} grants={stats['purged_grants']} mpus={stats['aborted_mpus']}",
            )
            return stats

        stats = await anyio.to_thread.run_sync(_run)
        return _json_response({"ok": True, "stats": stats})

    # ==================== 在途分片上传管理 ====================

    async def admin_pending_uploads(request: Request) -> Response:
        auth, _, err = await _authenticate_admin(request)
        if err is not None or auth is None:
            return err  # type: ignore[return-value]
        directory = request.query_params.get("directory", "")
        try:
            uploads = await anyio.to_thread.run_sync(svc.list_pending_uploads, auth, directory)
        except ServiceError as exc:
            return _json_response({"error": str(exc)}, _status_for_error(exc))
        return _json_response(
            {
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
        )

    async def admin_pending_upload_abort(request: Request) -> Response:
        auth, _, err = await _authenticate_admin(request)
        if err is not None or auth is None:
            return err  # type: ignore[return-value]
        try:
            b = (await request.json()) or {}
        except Exception:
            return _json_response({"error": "请求体须为 JSON"}, 400)
        full_path = str(b.get("path", "") or "").strip().strip("/")
        upload_id = str(b.get("upload_id", "") or "").strip()
        if not full_path or not upload_id:
            return _json_response({"error": "缺少 path 或 upload_id"}, 400)
        try:
            await anyio.to_thread.run_sync(
                svc.abort_upload, auth, dir_name(full_path), base_name(full_path), upload_id
            )
        except ServiceError as exc:
            return _json_response({"error": str(exc)}, _status_for_error(exc))
        return _json_response({"ok": True})

    # ==================== 授权凭据管理 (Upload Key / Share Link / Share Key / Drop Link) ====================

    async def admin_grants_list(request: Request) -> Response:
        auth, _, err = await _authenticate_admin(request)
        if err is not None or auth is None:
            return err  # type: ignore[return-value]
        kind = request.query_params.get("kind", "").strip()
        status = request.query_params.get("status", "all").strip() or "all"
        q = request.query_params.get("q", "").strip().lower()

        def _query() -> dict[str, Any]:
            now = svc.now()
            grants = svc.list_all_grants(auth, kind=kind, status=status)
            items: list[dict[str, Any]] = []
            for g in grants:
                if q:
                    hay = f"{g.id} {g.kind} {g.directory} {g.target_file} {g.note} {g.key_hint}".lower()
                    if q not in hay:
                        continue
                items.append(_serialize_grant(g, now))
            return {"grants": items, "total": len(items)}

        try:
            payload = await anyio.to_thread.run_sync(_query)
        except ServiceError as exc:
            return _json_response({"error": str(exc)}, _status_for_error(exc))
        return _json_response(payload)

    async def admin_grants_create(request: Request) -> Response:
        auth, _, err = await _authenticate_admin(request)
        if err is not None or auth is None:
            return err  # type: ignore[return-value]
        try:
            b = (await request.json()) or {}
        except Exception:
            return _json_response({"error": "请求体须为 JSON"}, 400)

        kind = str(b.get("kind", "") or "").strip()
        directory = str(b.get("directory", "") or "")
        file_path = str(b.get("file_path", "") or "")
        note = str(b.get("note", "") or "")
        passcode = str(b.get("passcode", "") or "")
        custom_key = str(b.get("custom_key", "") or "")
        allow_root = bool(b.get("allow_root", False))
        blind = bool(b.get("blind", True))

        try:
            max_size_mb = _int_or_default(b, "max_size_mb", 0)
            max_total_mb = _int_or_default(b, "max_total_mb", 0)
            max_files = _int_or_default(b, "max_files", 0)
            max_downloads = _int_or_default(b, "max_downloads", 0)
            ttl_minutes = _int_or_default(b, "ttl_minutes", 1440)
            exact_exp = _parse_iso_dt(b.get("expires_at"))
        except ValidationError as exc:
            return _json_response({"error": str(exc)}, 400)

        def _create() -> dict[str, Any]:
            now = svc.now()
            eff_ttl = ttl_minutes
            if exact_exp is not None:
                diff = (exact_exp - now).total_seconds()
                if diff <= 0:
                    raise ValidationError("到期时间必须晚于当前时间")
                eff_ttl = max(1, math.ceil(diff / 60.0))

            if kind == KIND_UPLOAD:
                token, g = svc.create_upload_key(
                    auth,
                    directory,
                    ttl_minutes=eff_ttl,
                    max_size_mb=max_size_mb,
                    max_total_mb=max_total_mb,
                    max_files=max_files,
                    note=note,
                    allow_root=allow_root,
                    allow_long_ttl=True,
                )
                if exact_exp is not None:
                    g = svc.store.update_grant(g.id, expires_at=exact_exp) or g
                mcp_url = f"{svc.cfg.public_url}/mcp"
                claude_cmd = (
                    f"claude mcp add --transport http rdos-upload {shlex.quote(mcp_url)} "
                    f"--header {shlex.quote(f'Authorization: Bearer {token}')}"
                )
                cli_cmd = (
                    f"rdos upload ./local.file example.file "
                    f"--url {shlex.quote(svc.cfg.public_url)} --key {shlex.quote(token)}"
                )
                return {
                    "grant": _serialize_grant(g, now),
                    "secret": {
                        "kind": KIND_UPLOAD,
                        "token": token,
                        "mcp_url": mcp_url,
                        "claude_cmd": claude_cmd,
                        "cli_cmd": cli_cmd,
                    },
                }

            if kind == KIND_SHARE:
                share_url, direct_url, g = svc.create_share_link(
                    auth,
                    directory=directory,
                    file_path=file_path,
                    ttl_minutes=eff_ttl,
                    note=note,
                    passcode=passcode,
                    max_downloads=max_downloads,
                    allow_root=allow_root,
                    allow_long_ttl=True,
                )
                if exact_exp is not None:
                    g = svc.store.update_grant(g.id, expires_at=exact_exp) or g
                return {
                    "grant": _serialize_grant(g, now),
                    "secret": {
                        "kind": KIND_SHARE,
                        "url": share_url,
                        "direct_url": direct_url,
                        "passcode": passcode,
                    },
                }

            if kind == KIND_SPACE:
                plain_key, web_url, quick_url, g = svc.create_share_key(
                    auth,
                    directory,
                    ttl_minutes=eff_ttl,
                    custom_key=custom_key,
                    max_size_mb=max_size_mb,
                    max_total_mb=max_total_mb,
                    max_files=max_files,
                    note=note,
                    allow_root=allow_root,
                    allow_long_ttl=True,
                )
                if exact_exp is not None:
                    g = svc.store.update_grant(g.id, expires_at=exact_exp) or g
                disp_key = (
                    f"{plain_key[:3]} {plain_key[3:]}"
                    if len(plain_key) == 6 and plain_key.isdigit()
                    else plain_key
                )
                return {
                    "grant": _serialize_grant(g, now),
                    "secret": {
                        "kind": KIND_SPACE,
                        "share_key": plain_key,
                        "display_key": disp_key,
                        "web_url": web_url,
                        "quick_url": quick_url,
                    },
                }

            if kind == KIND_DROP:
                drop_url, g = svc.create_drop_link(
                    auth,
                    directory,
                    ttl_minutes=eff_ttl,
                    max_size_mb=max_size_mb,
                    max_total_mb=max_total_mb,
                    max_files=max_files,
                    passcode=passcode,
                    blind=blind,
                    note=note,
                    allow_root=allow_root,
                    allow_long_ttl=True,
                )
                if exact_exp is not None:
                    g = svc.store.update_grant(g.id, expires_at=exact_exp) or g
                return {
                    "grant": _serialize_grant(g, now),
                    "secret": {
                        "kind": KIND_DROP,
                        "url": drop_url,
                        "passcode": passcode,
                    },
                }

            raise ValidationError("kind 仅支持 upload | share | space | drop")

        try:
            payload = await anyio.to_thread.run_sync(_create)
        except ServiceError as exc:
            return _json_response({"error": str(exc)}, _status_for_error(exc))
        return _json_response(payload, 201)

    async def admin_grant_update(request: Request) -> Response:
        auth, _, err = await _authenticate_admin(request)
        if err is not None or auth is None:
            return err  # type: ignore[return-value]
        grant_id = request.path_params.get("grant_id", "")
        try:
            b = (await request.json()) or {}
        except Exception:
            return _json_response({"error": "请求体须为 JSON"}, 400)

        try:
            exp_dt = _parse_iso_dt(b.get("expires_at")) if "expires_at" in b else None
            ttl_minutes = _opt_int_field(b, "ttl_minutes")
            max_size_mb = _opt_int_field(b, "max_size_mb")
            max_total_mb = _opt_int_field(b, "max_total_mb")
            max_files = _opt_int_field(b, "max_files")
            max_downloads = _opt_int_field(b, "max_downloads")
        except ValidationError as exc:
            return _json_response({"error": str(exc)}, 400)

        note = str(b["note"]) if "note" in b and b["note"] is not None else None
        passcode: str | None = None
        if "passcode" in b and b["passcode"] is not None:
            passcode = str(b["passcode"])
        blind: bool | None = None
        if "blind" in b and b["blind"] is not None:
            blind = bool(b["blind"])

        try:
            updated = await anyio.to_thread.run_sync(
                lambda: svc.update_grant(
                    auth,
                    grant_id,
                    expires_at=exp_dt,
                    ttl_minutes=ttl_minutes,
                    note=note,
                    max_size_mb=max_size_mb,
                    max_total_mb=max_total_mb,
                    max_files=max_files,
                    max_downloads=max_downloads,
                    passcode=passcode,
                    blind=blind,
                )
            )
        except ServiceError as exc:
            return _json_response({"error": str(exc)}, _status_for_error(exc))
        return _json_response({"ok": True, "grant": _serialize_grant(updated, svc.now())})

    async def admin_grant_revoke(request: Request) -> Response:
        auth, _, err = await _authenticate_admin(request)
        if err is not None or auth is None:
            return err  # type: ignore[return-value]
        grant_id = request.path_params.get("grant_id", "")
        try:
            kind = await anyio.to_thread.run_sync(svc.revoke_grant, auth, grant_id)
        except ServiceError as exc:
            return _json_response({"error": str(exc)}, _status_for_error(exc))
        return _json_response({"ok": True, "id": grant_id, "kind": kind})

    async def admin_grant_delete(request: Request) -> Response:
        auth, _, err = await _authenticate_admin(request)
        if err is not None or auth is None:
            return err  # type: ignore[return-value]
        grant_id = request.path_params.get("grant_id", "")
        try:
            kind = await anyio.to_thread.run_sync(svc.delete_grant, auth, grant_id)
        except ServiceError as exc:
            return _json_response({"error": str(exc)}, _status_for_error(exc))
        return _json_response({"ok": True, "id": grant_id, "kind": kind})

    # ==================== 审计日志 ====================

    async def admin_audit_logs(request: Request) -> Response:
        auth, _, err = await _authenticate_admin(request)
        if err is not None or auth is None:
            return err  # type: ignore[return-value]
        action = request.query_params.get("action", "").strip()
        q = request.query_params.get("q", "").strip().lower()
        try:
            limit = int(request.query_params.get("limit", "100") or "100")
        except ValueError:
            limit = 100

        def _query() -> dict[str, Any]:
            recs = svc.query_audit_logs(auth, limit=max(limit, 200) if q else limit, action=action)
            items: list[dict[str, Any]] = []
            for r in recs:
                if q:
                    hay = f"{r.actor_role} {r.key_id} {r.client_ip} {r.action} {r.target_path} {r.detail}".lower()
                    if q not in hay:
                        continue
                items.append(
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
                )
                if len(items) >= limit:
                    break
            return {"logs": items}

        try:
            payload = await anyio.to_thread.run_sync(_query)
        except ServiceError as exc:
            return _json_response({"error": str(exc)}, _status_for_error(exc))
        return _json_response(payload)

    return [
        Route("/admin", admin_page, methods=["GET"]),
        Route("/admin/", admin_page, methods=["GET"]),
        Route("/api/admin/auth", admin_auth, methods=["POST"]),
        Route("/api/admin/logout", admin_logout, methods=["POST"]),
        Route("/api/admin/session", admin_session, methods=["GET"]),
        Route("/api/admin/overview", admin_overview, methods=["GET"]),
        # Files & Directories
        Route("/api/admin/files", admin_files, methods=["GET"]),
        Route("/api/admin/stat", admin_stat, methods=["GET"]),
        Route("/api/admin/mkdir", admin_mkdir, methods=["POST"]),
        Route("/api/admin/upload/plan", admin_upload_plan, methods=["POST"]),
        Route("/api/admin/upload/part-urls", admin_upload_part_urls, methods=["POST"]),
        Route("/api/admin/upload/complete", admin_upload_complete, methods=["POST"]),
        Route("/api/admin/upload/abort", admin_upload_abort, methods=["POST"]),
        Route("/api/admin/download", admin_download, methods=["GET"]),
        Route("/api/admin/presign-download", admin_presign_download, methods=["POST"]),
        Route("/api/admin/text", admin_text_get, methods=["GET"]),
        Route("/api/admin/text", admin_text_post, methods=["POST"]),
        Route("/api/admin/move", admin_move, methods=["POST"]),
        Route("/api/admin/copy", admin_copy, methods=["POST"]),
        Route("/api/admin/delete", admin_delete, methods=["POST"]),
        # Expiries & Janitor
        Route("/api/admin/expiries", admin_expiries_list, methods=["GET"]),
        Route("/api/admin/expiries", admin_expiries_set, methods=["POST"]),
        Route("/api/admin/janitor", admin_janitor, methods=["POST"]),
        # Pending Multipart Uploads
        Route("/api/admin/uploads", admin_pending_uploads, methods=["GET"]),
        Route("/api/admin/uploads/abort", admin_pending_upload_abort, methods=["POST"]),
        # Grants (Upload Key / Share Link / Share Key / Drop Link)
        Route("/api/admin/grants", admin_grants_list, methods=["GET"]),
        Route("/api/admin/grants", admin_grants_create, methods=["POST"]),
        Route("/api/admin/grants/{grant_id:str}", admin_grant_update, methods=["PATCH"]),
        Route("/api/admin/grants/{grant_id:str}/update", admin_grant_update, methods=["POST"]),
        Route("/api/admin/grants/{grant_id:str}/revoke", admin_grant_revoke, methods=["POST"]),
        Route("/api/admin/grants/{grant_id:str}", admin_grant_delete, methods=["DELETE"]),
        # Audit Logs
        Route("/api/admin/audit", admin_audit_logs, methods=["GET"]),
    ]
