"""鉴权上下文、凭据校验、日志脱敏与滑动窗口限流器。"""

from __future__ import annotations

import contextvars
import hmac
import threading
import time
from collections import deque
from dataclasses import dataclass
from typing import Mapping

from .store import KIND_UPLOAD, Grant, Store, hash_secret

ROLE_POWER = "power"
ROLE_UPLOADER = "uploader"
ROLE_SHARE = "share"
ROLE_DROP = "drop"
ROLE_SPACE = "space"


@dataclass(frozen=True)
class AuthInfo:
    role: str
    scope: str = ""
    key_id: str = ""
    grant: Grant | None = None
    client_ip: str = ""


current_auth: contextvars.ContextVar[AuthInfo | None] = contextvars.ContextVar(
    "rdos_current_auth", default=None
)


def extract_bearer(auth_header: str | None) -> str:
    if not auth_header:
        return ""
    parts = auth_header.split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return ""
    return parts[1].strip()


def extract_client_ip(
    headers: Mapping[str, str],
    client_host: str | None,
    *,
    trust_proxy: bool = False,
) -> str:
    if trust_proxy:
        xff = headers.get("x-forwarded-for", "")
        if xff:
            first = xff.split(",", 1)[0].strip()
            if first:
                return first
        xri = headers.get("x-real-ip", "").strip()
        if xri:
            return xri
    return client_host or ""


def authenticate_mcp_token(
    api_key_hash: str,
    store: Store,
    token: str,
    *,
    client_ip: str = "",
) -> AuthInfo | None:
    if not token:
        return None
    if hmac.compare_digest(hash_secret(token), api_key_hash):
        return AuthInfo(role=ROLE_POWER, scope="", key_id="power", client_ip=client_ip)
    grant = store.lookup(KIND_UPLOAD, token)
    if grant is not None:
        store.touch_grant(grant.id)
        return AuthInfo(
            role=ROLE_UPLOADER,
            scope=grant.directory,
            key_id=grant.id,
            grant=grant,
            client_ip=client_ip,
        )
    return None


def _mask_token(tok: str) -> str:
    parts = tok.split("_", 2)
    if len(parts) == 3 and parts[0] and parts[1]:
        return f"{parts[0]}_{parts[1]}_***"
    return "***"


def redact_path(path: str) -> str:
    """对 URL 路径中的分享/上传/空间 token 脱敏，同时保留子路由（/meta、/list、/download）便于排障。"""
    for prefix in ("/api/share/", "/api/drop/", "/s/", "/d/", "/u/", "/k/"):
        if path.startswith(prefix):
            rest = path[len(prefix) :]
            if "/" in rest:
                tok, tail = rest.split("/", 1)
                return f"{prefix}{_mask_token(tok)}/{tail}"
            return f"{prefix}{_mask_token(rest)}"
    return path


class SlidingWindowRateLimiter:
    """轻量线程安全滑动窗口限流器（按 IP/键每分钟请求上限）。"""

    def __init__(self, max_per_minute: int, *, window_seconds: float = 60.0) -> None:
        self._limit = max_per_minute
        self._window = window_seconds
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = {}
        self._last_gc = time.monotonic()

    @property
    def enabled(self) -> bool:
        return self._limit > 0

    def allow(self, key: str, *, now: float | None = None) -> tuple[bool, int]:
        """返回 (是否放行, 若被限流时建议重试秒数)。"""
        if self._limit <= 0:
            return True, 0
        ts = time.monotonic() if now is None else now
        cutoff = ts - self._window
        with self._lock:
            if ts - self._last_gc > self._window and len(self._buckets) > 256:
                stale = [k for k, q in self._buckets.items() if not q or q[-1] <= cutoff]
                for k in stale:
                    del self._buckets[k]
                self._last_gc = ts

            q = self._buckets.get(key)
            if q is None:
                q = deque()
                self._buckets[key] = q
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= self._limit:
                retry_after = max(1, int(self._window - (ts - q[0])) + 1)
                return False, retry_after
            q.append(ts)
            return True, 0
