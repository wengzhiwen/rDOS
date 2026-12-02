"""ASGI 应用组装：MCP Streamable HTTP 双角色路由、Web 分享/投放路由、流式兼容日志与限流。"""

from __future__ import annotations

import asyncio
import json
import logging
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import anyio
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from mcp.server.transport_security import TransportSecuritySettings
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import BaseRoute, Match
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from .admin import build_admin_routes
from .auth import (
    ROLE_POWER,
    SlidingWindowRateLimiter,
    authenticate_mcp_token,
    current_auth,
    extract_bearer,
    extract_client_ip,
    redact_path,
)
from .config import Config
from .mcpserver import build_mcp_servers
from .objectstore import ObjectStore
from .service import Service
from .store import Store, hash_secret
from .web import build_web_routes

logger = logging.getLogger("rdos")


def configure_logging(log_format: str = "text") -> None:
    root = logging.getLogger("rdos")
    root.setLevel(logging.INFO)
    if not root.handlers:
        handler = logging.StreamHandler()
        if log_format == "json":
            handler.setFormatter(logging.Formatter("%(message)s"))
        else:
            handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
        root.addHandler(handler)
    root.propagate = False


def _log_event(log_format: str, event: str, **fields: Any) -> None:
    if log_format == "json":
        payload = {"event": event, **fields}
        logger.info(json.dumps(payload, ensure_ascii=False))
    else:
        kv = " ".join(f"{k}={v}" for k, v in fields.items())
        logger.info("%s %s", event, kv)


class _AccessLogAndRateLimitMiddleware:
    """纯 ASGI 中间件：绝不缓冲 SSE 流式响应，日志自动对敏感路径脱敏，并实施每 IP 限流。"""

    def __init__(
        self,
        app: ASGIApp,
        *,
        limiter: SlidingWindowRateLimiter,
        trust_proxy: bool,
        log_format: str,
    ) -> None:
        self.app = app
        self.limiter = limiter
        self.trust_proxy = trust_proxy
        self.log_format = log_format

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")
        method = scope.get("method", "GET")
        headers = {k.decode("latin1").lower(): v.decode("latin1") for k, v in scope.get("headers", [])}
        client = scope.get("client")
        client_host = client[0] if client else ""
        client_ip = extract_client_ip(headers, client_host, trust_proxy=self.trust_proxy)

        # 健康检查不限流
        if self.limiter.enabled and path not in ("/healthz", "/readyz"):
            allowed, retry_after = self.limiter.allow(client_ip or "unknown")
            if not allowed:
                resp = JSONResponse(
                    {"error": "请求过于频繁，请稍后重试"},
                    status_code=429,
                    headers={"Retry-After": str(retry_after), "Cache-Control": "no-store"},
                )
                await resp(scope, receive, send)
                _log_event(
                    self.log_format,
                    "http",
                    method=method,
                    path=redact_path(path),
                    status=429,
                    ip=client_ip or "-",
                    dur_ms=0,
                )
                return

        start = time.monotonic()
        status_code = 200

        async def send_wrapper(message: Message) -> None:
            nonlocal status_code
            if message["type"] == "http.response.start":
                status_code = int(message["status"])
            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
        finally:
            dur_ms = int((time.monotonic() - start) * 1000)
            _log_event(
                self.log_format,
                "http",
                method=method,
                path=redact_path(path),
                status=status_code,
                ip=client_ip or "-",
                dur_ms=dur_ms,
            )


class _MCPAuthDispatchApp:
    """纯 ASGI MCP 入口：Bearer 鉴权 -> ContextVar 注入 -> 分发至全权限或受限 SessionManager。"""

    def __init__(
        self,
        *,
        cfg: Config,
        store: Store,
        full_mgr: StreamableHTTPSessionManager,
        restricted_mgr: StreamableHTTPSessionManager,
    ) -> None:
        self._cfg = cfg
        self._store = store
        self._api_key_hash = hash_secret(cfg.api_key)
        self._full_mgr = full_mgr
        self._restricted_mgr = restricted_mgr

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            return

        headers = {k.decode("latin1").lower(): v.decode("latin1") for k, v in scope.get("headers", [])}
        token = extract_bearer(headers.get("authorization"))
        client = scope.get("client")
        client_ip = extract_client_ip(headers, client[0] if client else "", trust_proxy=self._cfg.trust_proxy)

        auth = await anyio.to_thread.run_sync(
            lambda: authenticate_mcp_token(self._api_key_hash, self._store, token, client_ip=client_ip)
        )
        if auth is None:
            resp = JSONResponse(
                {"error": "unauthorized: 请在 Authorization: Bearer 头中提供有效的 API key 或上传 key"},
                status_code=401,
                headers={"WWW-Authenticate": 'Bearer realm="rdos"', "Cache-Control": "no-store"},
            )
            await resp(scope, receive, send)
            return

        ctx_token = current_auth.set(auth)
        try:
            mgr = self._full_mgr if auth.role == ROLE_POWER else self._restricted_mgr
            await mgr.handle_request(scope, receive, send)
        finally:
            current_auth.reset(ctx_token)


class _ExactASGIRoute(BaseRoute):
    """精确匹配路径（兼容有无尾斜杠）并直接透传原生 ASGI，避免 Starlette Mount 产生 307 重定向。"""

    def __init__(self, path: str, app: ASGIApp) -> None:
        self._paths = {path.rstrip("/"), path.rstrip("/") + "/"}
        self.app = app

    def matches(self, scope: Scope) -> tuple[Match, Scope]:
        if scope["type"] == "http" and scope.get("path", "") in self._paths:
            return Match.FULL, {"endpoint": self.app}
        return Match.NONE, {}

    async def handle(self, scope: Scope, receive: Receive, send: Send) -> None:
        await self.app(scope, receive, send)


def create_app(
    cfg: Config,
    store: Store,
    object_store: ObjectStore,
    *,
    enable_janitor: bool = True,
) -> Starlette:
    svc = Service(cfg, store, object_store)
    full_srv, restricted_srv = build_mcp_servers(svc)

    # /mcp 强制 Bearer 鉴权，禁用默认 DNS rebinding host 白名单以免反向代理下误报 421
    sec = TransportSecuritySettings(enable_dns_rebinding_protection=False)
    full_mgr = StreamableHTTPSessionManager(
        app=full_srv,
        stateless=True,
        max_request_body_size=4 * 1024 * 1024,
        security_settings=sec,
    )
    restricted_mgr = StreamableHTTPSessionManager(
        app=restricted_srv,
        stateless=True,
        max_request_body_size=4 * 1024 * 1024,
        security_settings=sec,
    )
    mcp_app = _MCPAuthDispatchApp(
        cfg=cfg,
        store=store,
        full_mgr=full_mgr,
        restricted_mgr=restricted_mgr,
    )

    async def _janitor_loop() -> None:
        while True:
            await asyncio.sleep(600)
            try:
                stats = await anyio.to_thread.run_sync(svc.run_janitor_once)
                if any(stats.values()):
                    _log_event(cfg.log_format, "janitor", **stats)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.warning("janitor error: %s", exc)

    @asynccontextmanager
    async def lifespan(_app: Starlette) -> AsyncIterator[None]:
        async with full_mgr.run(), restricted_mgr.run():
            janitor_task: asyncio.Task[None] | None = None
            if enable_janitor:
                janitor_task = asyncio.create_task(_janitor_loop())
            try:
                yield
            finally:
                if janitor_task is not None:
                    janitor_task.cancel()
                    try:
                        await janitor_task
                    except asyncio.CancelledError:
                        pass

    routes: list[BaseRoute] = [*build_web_routes(svc), *build_admin_routes(svc)]
    routes.append(_ExactASGIRoute("/mcp", app=mcp_app))

    app = Starlette(routes=routes, lifespan=lifespan)
    limiter = SlidingWindowRateLimiter(cfg.rate_limit_rpm)
    app.add_middleware(
        _AccessLogAndRateLimitMiddleware,
        limiter=limiter,
        trust_proxy=cfg.trust_proxy,
        log_format=cfg.log_format,
    )
    app.state.service = svc
    app.state.config = cfg
    return app
