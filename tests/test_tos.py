from __future__ import annotations

from datetime import datetime, timezone
from urllib.parse import parse_qs, urlparse

import boto3
import pytest
from botocore.config import Config as BotoConfig
from botocore.stub import Stubber

from rdos.config import Config
from rdos.objectstore import ObjectStoreError
from rdos.tos import TOSStore, calc_copy_part_size, escape_copy_source_key


def _cfg(*, public_endpoint: str = "") -> Config:
    return Config(
        api_key="master-key-0123456789abcdef",
        addr=":8080",
        host="127.0.0.1",
        port=8080,
        public_url="https://files.example.com",
        db_path=":memory:",
        endpoint="https://tos-s3-cn-beijing.ivolces.com",
        public_endpoint=public_endpoint,
        region="cn-beijing",
        access_key="test-ak",
        secret_key="test-sk",
        bucket="rdos-bucket",
        root_prefix="root/",
        path_style=False,
    )


def test_copy_source_escaping_and_part_size_ceiling() -> None:
    # 绝不把 '/' 转成 '%2F'
    escaped = escape_copy_source_key("dir/子目录/my file.txt")
    assert "/" in escaped and "%2F" not in escaped
    assert escaped.startswith("dir/") and escaped.endswith("my%20file.txt")

    # 边界：刚好超过 10,000 GiB，截断除法会溢出成 10,001 片，向上取整必须 <= 10,000 片
    size = 10_000 * (1 << 30) + 500
    part_sz = calc_copy_part_size(size)
    parts = (size + part_sz - 1) // part_sz
    assert parts <= 10_000
    assert part_sz <= (5 << 30)


def test_tos_dual_endpoint_and_signed_content_length() -> None:
    cfg = _cfg(public_endpoint="https://cdn-dl.example.com")
    store = TOSStore(cfg)

    put_url = store.presign_put(
        "proj/a.bin",
        600,
        content_type="application/octet-stream",
        content_length=4096,
        metadata={"sha256": "a" * 64},
    )
    parsed = urlparse(put_url)
    # 预签名走公网/自定义域名端点（virtual-hosted style 包含 bucket 与自定义域）
    assert "cdn-dl.example.com" in (parsed.hostname or "")
    qs = parse_qs(parsed.query)
    signed_headers = qs.get("X-Amz-SignedHeaders", [""])[0].lower()
    assert "content-length" in signed_headers
    assert "content-type" in signed_headers


def test_tos_copy_delete_prefix_and_list_mpus_with_stubber() -> None:
    cfg = _cfg()
    client = boto3.client(
        "s3",
        endpoint_url=cfg.endpoint,
        aws_access_key_id=cfg.access_key,
        aws_secret_access_key=cfg.secret_key,
        config=BotoConfig(
            region_name=cfg.region,
            signature_version="s3v4",
            request_checksum_calculation="when_required",
            response_checksum_validation="when_required",
        ),
    )
    store = TOSStore(cfg, client=client, presign_client=client)

    with Stubber(client) as stub:
        # 1) Copy >5GiB 保留 ContentType 与 Metadata，使用正确 CopySource dict
        big_size = (5 << 30) + 100
        stub.add_response(
            "head_object",
            {
                "ContentLength": big_size,
                "ETag": '"src-etag"',
                "ContentType": "application/x-tar",
                "Metadata": {"sha256": "b" * 64},
                "LastModified": datetime(2026, 1, 1, tzinfo=timezone.utc),
            },
            {"Bucket": "rdos-bucket", "Key": "root/a/src.tar"},
        )
        stub.add_response(
            "create_multipart_upload",
            {"UploadId": "u-copy-1"},
            {
                "Bucket": "rdos-bucket",
                "Key": "root/b/dst.tar",
                "ContentType": "application/x-tar",
                "Metadata": {"sha256": "b" * 64},
            },
        )
        part_sz = 1 << 30
        offset = 0
        part_no = 1
        expected_parts = []
        while offset < big_size:
            length = min(part_sz, big_size - offset)
            stub.add_response(
                "upload_part_copy",
                {"CopyPartResult": {"ETag": f'"et-{part_no}"'}},
                {
                    "Bucket": "rdos-bucket",
                    "Key": "root/b/dst.tar",
                    "UploadId": "u-copy-1",
                    "PartNumber": part_no,
                    "CopySource": {"Bucket": "rdos-bucket", "Key": "root/a/src.tar"},
                    "CopySourceRange": f"bytes={offset}-{offset + length - 1}",
                },
            )
            expected_parts.append({"PartNumber": part_no, "ETag": f'"et-{part_no}"'})
            offset += length
            part_no += 1
        stub.add_response(
            "complete_multipart_upload",
            {"ETag": '"final"'},
            {
                "Bucket": "rdos-bucket",
                "Key": "root/b/dst.tar",
                "UploadId": "u-copy-1",
                "MultipartUpload": {"Parts": expected_parts},
            },
        )
        store.copy("a/src.tar", "b/dst.tar")

        # 2) ListMPUs 多页翻页
        stub.add_response(
            "list_multipart_uploads",
            {
                "IsTruncated": True,
                "NextKeyMarker": "root/p1",
                "NextUploadIdMarker": "id1",
                "Uploads": [{"Key": "root/p1", "UploadId": "id1", "Initiated": datetime(2026, 1, 1, tzinfo=timezone.utc)}],
            },
            {"Bucket": "rdos-bucket", "MaxUploads": 1000, "Prefix": "root/"},
        )
        stub.add_response(
            "list_multipart_uploads",
            {
                "IsTruncated": False,
                "Uploads": [{"Key": "root/p2", "UploadId": "id2", "Initiated": datetime(2026, 1, 2, tzinfo=timezone.utc)}],
            },
            {
                "Bucket": "rdos-bucket",
                "MaxUploads": 1000,
                "Prefix": "root/",
                "KeyMarker": "root/p1",
                "UploadIdMarker": "id1",
            },
        )
        mpus = store.list_mpus("")
        assert [u.path for u in mpus] == ["p1", "p2"]

        # 3) DeletePrefix 部分失败时报错且计数准确（1 成功 1 失败）
        stub.add_response(
            "list_objects_v2",
            {"Contents": [{"Key": "root/tmp/1"}, {"Key": "root/tmp/2"}]},
            {"Bucket": "rdos-bucket", "Prefix": "root/tmp/", "MaxKeys": 100},
        )
        stub.add_response(
            "delete_objects",
            {"Errors": [{"Key": "root/tmp/2", "Message": "AccessDenied"}]},
            {
                "Bucket": "rdos-bucket",
                "Delete": {"Objects": [{"Key": "root/tmp/1"}, {"Key": "root/tmp/2"}], "Quiet": True},
            },
        )
        with pytest.raises(ObjectStoreError, match="已删除 1 个"):
            store.delete_prefix("tmp", 100)
