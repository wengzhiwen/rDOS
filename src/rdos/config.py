"""服务配置加载与严格校验。"""

from __future__ import annotations

import os
import re
import secrets
from dataclasses import dataclass
from urllib.parse import urlparse

from dotenv import load_dotenv

from .paths import BadPathError, clean_dir_path, ensure_slash

_ENDPOINT_REGION_RE = re.compile(r"^tos(-s3)?-([a-z0-9-]+)\.i?volces\.com$", re.IGNORECASE)


class ConfigError(ValueError):
    """配置缺失或不合法。"""


@dataclass(frozen=True)
class Config:
    api_key: str
    addr: str
    host: str
    port: int
    public_url: str
    db_path: str
    endpoint: str
    public_endpoint: str
    region: str
    access_key: str
    secret_key: str
    bucket: str
    root_prefix: str
    path_style: bool = False
    log_format: str = "text"
    trust_proxy: bool = False
    rate_limit_rpm: int = 120
    auto_abort_orphan_uploads: bool = False
    inline_text_max_bytes: int = 512 * 1024

    @property
    def is_tos_native_warning(self) -> bool:
        """若端点看起来是火山引擎原生非 S3 端点（tos-<region>.volces.com）则告警。"""
        host = (urlparse(self.endpoint).hostname or "").lower()
        return host.startswith("tos-") and not host.startswith("tos-s3-") and host.endswith("volces.com")


def _env(key: str, default: str = "", *fallbacks: str) -> str:
    for k in (key, *fallbacks):
        val = os.environ.get(k)
        if val is not None and val.strip() != "":
            return val.strip()
    return default


def _env_bool(key: str, default: bool = False) -> bool:
    raw = _env(key, "")
    if not raw:
        return default
    return raw.lower() in ("1", "true", "yes", "on")


def _env_int(key: str, default: int, *, min_value: int = 0) -> int:
    raw = _env(key, "")
    if not raw:
        return default
    try:
        val = int(raw)
    except ValueError as exc:
        raise ConfigError(f"{key} 必须是整数: {raw!r}") from exc
    if val < min_value:
        raise ConfigError(f"{key} 不能小于 {min_value}: {val}")
    return val


def region_from_endpoint(endpoint: str) -> str:
    parsed = urlparse(endpoint)
    host = parsed.hostname or ""
    m = _ENDPOINT_REGION_RE.match(host)
    if m:
        return m.group(2)
    return ""


def _validate_http_url(raw: str, name: str, *, auto_https: bool = False) -> str:
    val = raw.strip()
    if auto_https and "://" not in val:
        val = "https://" + val
    parsed = urlparse(val)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ConfigError(f"{name} 无效（需为合法 http/https URL）: {raw!r}")
    return val.rstrip("/")


def parse_addr(addr: str) -> tuple[str, int]:
    raw = addr.strip()
    if not raw:
        return "0.0.0.0", 8080
    if raw.startswith(":"):
        host = "0.0.0.0"
        port_s = raw[1:]
    elif ":" in raw:
        host, port_s = raw.rsplit(":", 1)
        host = host.strip("[]") or "0.0.0.0"
    else:
        raise ConfigError(f"RDOS_ADDR 格式无效（期望 :8080 或 127.0.0.1:8080）: {addr!r}")
    try:
        port = int(port_s)
    except ValueError as exc:
        raise ConfigError(f"RDOS_ADDR 端口无效: {addr!r}") from exc
    if not (1 <= port <= 65535):
        raise ConfigError(f"RDOS_ADDR 端口须在 1~65535: {port}")
    return host, port


def load_config(*, dotenv_path: str | None = None, load_env_file: bool = True) -> Config:
    if load_env_file:
        load_dotenv(dotenv_path=dotenv_path, override=False)

    api_key = _env("RDOS_API_KEY")
    addr = _env("RDOS_ADDR", ":8080")
    public_url_raw = _env("RDOS_PUBLIC_URL", "http://127.0.0.1:8080")
    db_path = _env("RDOS_DB_PATH", "./rdos.db", "RDOS_STATE_FILE")
    endpoint_raw = _env("RDOS_TOS_ENDPOINT", "", "RDOS_S3_ENDPOINT")
    public_endpoint_raw = _env("RDOS_TOS_PUBLIC_ENDPOINT", "", "RDOS_S3_PUBLIC_ENDPOINT")
    region = _env("RDOS_TOS_REGION", "", "RDOS_S3_REGION")
    access_key = _env("RDOS_TOS_AK", "", "RDOS_S3_AK")
    secret_key = _env("RDOS_TOS_SK", "", "RDOS_S3_SK")
    bucket = _env("RDOS_TOS_BUCKET", "", "RDOS_S3_BUCKET")
    root_prefix_raw = _env("RDOS_ROOT_PREFIX", "")
    path_style = _env_bool("RDOS_PATH_STYLE", False)
    log_format = _env("RDOS_LOG_FORMAT", "text").lower()
    trust_proxy = _env_bool("RDOS_TRUST_PROXY", False)
    rate_limit_rpm = _env_int("RDOS_RATE_LIMIT_RPM", 120, min_value=0)
    auto_abort = _env_bool("RDOS_AUTO_ABORT_UPLOADS", False)
    inline_max_bytes = _env_int("RDOS_INLINE_MAX_BYTES", 512 * 1024, min_value=1024)

    missing: list[str] = []
    if not api_key:
        missing.append("RDOS_API_KEY")
    if not endpoint_raw:
        missing.append("RDOS_TOS_ENDPOINT")
    if not access_key:
        missing.append("RDOS_TOS_AK")
    if not secret_key:
        missing.append("RDOS_TOS_SK")
    if not bucket:
        missing.append("RDOS_TOS_BUCKET")
    if missing:
        hint = ""
        if not api_key:
            hint = f"\n可先生成随机 API key: RDOS_API_KEY={secrets.token_hex(24)}"
        raise ConfigError(f"缺少必填配置: {', '.join(missing)}{hint}")

    if len(api_key) < 16:
        raise ConfigError("RDOS_API_KEY 长度至少 16 字符")

    host, port = parse_addr(addr)
    public_url = _validate_http_url(public_url_raw, "RDOS_PUBLIC_URL")
    endpoint = _validate_http_url(endpoint_raw, "RDOS_TOS_ENDPOINT", auto_https=True)
    public_endpoint = (
        _validate_http_url(public_endpoint_raw, "RDOS_TOS_PUBLIC_ENDPOINT", auto_https=True)
        if public_endpoint_raw
        else ""
    )

    if not region:
        region = region_from_endpoint(endpoint)
        if not region:
            raise ConfigError(
                "RDOS_TOS_REGION 未设置, 且无法从端点推断 (期望形如 tos-s3-cn-beijing.volces.com)"
            )

    try:
        root_clean = clean_dir_path(root_prefix_raw)
    except BadPathError as exc:
        raise ConfigError(f"RDOS_ROOT_PREFIX 无效: {exc}") from exc

    if log_format not in ("text", "json"):
        raise ConfigError("RDOS_LOG_FORMAT 仅支持 text 或 json")

    return Config(
        api_key=api_key,
        addr=addr,
        host=host,
        port=port,
        public_url=public_url,
        db_path=db_path,
        endpoint=endpoint,
        public_endpoint=public_endpoint,
        region=region,
        access_key=access_key,
        secret_key=secret_key,
        bucket=bucket,
        root_prefix=ensure_slash(root_clean),
        path_style=path_style,
        log_format=log_format,
        trust_proxy=trust_proxy,
        rate_limit_rpm=rate_limit_rpm,
        auto_abort_orphan_uploads=auto_abort,
        inline_text_max_bytes=inline_max_bytes,
    )
