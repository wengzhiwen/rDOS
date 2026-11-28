from __future__ import annotations

import pytest

from rdos.config import ConfigError, load_config, parse_addr, region_from_endpoint
from rdos.paths import (
    BadPathError,
    clean_dir_path,
    clean_file_path,
    content_disposition,
    human_size,
    is_safe_inline_preview,
    join_file_path,
    key_within,
    path_allowed,
    rfc5987_encode,
)


def test_clean_dir_and_file_paths() -> None:
    # 目录允许尾斜杠（解决 AI Agent 高频踩坑）
    assert clean_dir_path("") == ""
    assert clean_dir_path("/") == ""
    assert clean_dir_path(".") == ""
    assert clean_dir_path("dataset/") == "dataset"
    assert clean_dir_path("  a/b/  ") == "a/b"
    assert clean_dir_path("中文/目录/") == "中文/目录"

    # 非法目录与控制字符全量拒绝
    for bad in [
        "..",
        "../x",
        "a/../b",
        "a/./b",
        "a//b",
        "/abs",
        "a\x00b",
        "a\nb",
        "a\rb",
        "a\tb",
        "a\x1bb",
        "a?b",
        "a#b",
        "a /b",
        "a/ b",
        "a\\..\\b",
    ]:
        with pytest.raises(BadPathError):
            clean_dir_path(bad)

    # 文件路径不允许空或尾斜杠
    assert clean_file_path("a/b.txt") == "a/b.txt"
    for bad_file in ["", "/", ".", "a/b/", "/a.txt", "a/../b.txt", "evil\nfile.txt"]:
        with pytest.raises(BadPathError):
            clean_file_path(bad_file)


def test_join_and_scope_checks() -> None:
    assert join_file_path("proj", "sub/a.txt") == "proj/sub/a.txt"
    assert join_file_path("proj/", "a.txt") == "proj/a.txt"
    assert join_file_path("", "top.txt") == "top.txt"
    for d, n in [("a", "../evil"), ("a", ".."), ("a", "/abs"), ("a", "b/../../c")]:
        with pytest.raises(BadPathError):
            join_file_path(d, n)

    # key_within 严格禁止同名外部文件越权
    assert key_within("proj", "proj/a.txt")
    assert not key_within("proj", "proj")
    assert not key_within("proj", "proj2/a.txt")
    assert not key_within("", "")
    assert key_within("", "top.txt")

    assert path_allowed("a/b", "a/b")
    assert path_allowed("a/b", "a/b/c")
    assert not path_allowed("a/b", "a")
    assert not path_allowed("a", "ab")


def test_rfc5987_and_inline_preview_security() -> None:
    # 单引号与括号必须被 RFC 5987 转义
    enc = rfc5987_encode("O'Reilly (2026) 中文.pdf")
    assert "'" not in enc and "(" not in enc and ")" not in enc

    cd = content_disposition("../../evil\r\nname.txt", "attachment")
    assert ".." not in cd and "\r" not in cd and "\n" not in cd
    assert 'filename="evil__name.txt"' in cd

    # 防范 Stored XSS：HTML / SVG / JS / XML 绝不允许 inline 预览
    assert not is_safe_inline_preview("evil.html", "text/html")
    assert not is_safe_inline_preview("icon.svg", "image/svg+xml")
    assert not is_safe_inline_preview("app.js", "application/javascript")
    assert not is_safe_inline_preview("data.xml", "application/xml")
    assert not is_safe_inline_preview("fake.png", "text/html")

    # 安全媒体与纯文本允许预览
    assert is_safe_inline_preview("photo.png", "image/png")
    assert is_safe_inline_preview("doc.pdf", "application/pdf")
    assert is_safe_inline_preview("notes.txt", "text/plain")
    assert is_safe_inline_preview("video.mp4", "video/mp4")


def test_human_size() -> None:
    assert human_size(-1) == "-"
    assert human_size(512) == "512 B"
    assert human_size(2048) == "2.0 KiB"
    assert human_size(5 << 30) == "5.0 GiB"


def test_config_loading_and_validation(monkeypatch: pytest.MonkeyPatch) -> None:
    for k in list(k for k in __import__("os").environ if k.startswith("RDOS_")):
        monkeypatch.delenv(k, raising=False)

    # 支持外网与 VPC 内网 ivolces.com 区域推断
    assert region_from_endpoint("https://tos-s3-cn-beijing.volces.com") == "cn-beijing"
    assert region_from_endpoint("https://tos-s3-cn-shanghai.ivolces.com") == "cn-shanghai"
    assert parse_addr(":9090") == ("0.0.0.0", 9090)
    assert parse_addr("127.0.0.1:8080") == ("127.0.0.1", 8080)

    monkeypatch.setenv("RDOS_API_KEY", "a" * 20)
    monkeypatch.setenv("RDOS_TOS_ENDPOINT", "tos-s3-cn-beijing.ivolces.com")
    monkeypatch.setenv("RDOS_TOS_PUBLIC_ENDPOINT", "https://dl.example.com/")
    monkeypatch.setenv("RDOS_TOS_AK", "ak")
    monkeypatch.setenv("RDOS_TOS_SK", "sk")
    monkeypatch.setenv("RDOS_TOS_BUCKET", "my-bucket")
    monkeypatch.setenv("RDOS_ROOT_PREFIX", "exchange/")  # 允许尾斜杠！

    cfg = load_config(load_env_file=False)
    assert cfg.region == "cn-beijing"
    assert cfg.endpoint == "https://tos-s3-cn-beijing.ivolces.com"
    assert cfg.public_endpoint == "https://dl.example.com"
    assert cfg.root_prefix == "exchange/"
    assert not cfg.is_tos_native_warning

    # 校验非法短 key
    monkeypatch.setenv("RDOS_API_KEY", "short")
    with pytest.raises(ConfigError, match="至少 16"):
        load_config(load_env_file=False)
