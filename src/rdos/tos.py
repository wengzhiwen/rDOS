"""基于 boto3 的火山引擎 TOS（及通用 S3 兼容）对象存储适配器。

特性：
- 仅控制面元数据与预签名，大文件字节直连对象存储；
- 关闭默认 aws-chunked checksum 以兼容火山引擎 TOS；
- 支持内外网/自定义域名双端点分离（RDOS_TOS_ENDPOINT + RDOS_TOS_PUBLIC_ENDPOINT）；
- 修复 CopySource 分段编码、>5GiB 分片复制向上取整与元数据保留、DeletePrefix 精确计数与 ListMPUs 完整翻页。
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote

import boto3
from botocore.config import Config as BotoConfig
from botocore.exceptions import BotoCoreError, ClientError

from .config import Config
from .objectstore import (
    Entry,
    FileInfo,
    ObjectNotFoundError,
    ObjectStoreError,
    ObjectTooLargeError,
    PartInfo,
    PendingUpload,
)
from .paths import base_name, ensure_slash, trim_root

DIRECT_PUT_MAX = 5 << 30  # 5 GiB
MAX_PART_SIZE = 5 << 30
MAX_PARTS = 10_000


def escape_copy_source_key(key: str) -> str:
    """按 '/' 分段 URL 编码对象 key，保留路径分隔符 '/' 不被转成 %2F。"""
    return "/".join(quote(seg, safe="-_.~") for seg in key.split("/"))


def calc_copy_part_size(total_size: int) -> int:
    """计算 >5GiB 服务端分片复制的单片大小，保证总片数 <= MAX_PARTS 且单片 <= 5GiB。"""
    part_size = 1 << 30  # 默认 1 GiB
    if total_size > part_size * MAX_PARTS:
        # 严格向上取整，防止余数产生第 10,001 片
        need = (total_size + MAX_PARTS - 1) // MAX_PARTS
        part_size = ((need + (1 << 20) - 1) // (1 << 20)) * (1 << 20)
    if part_size > MAX_PART_SIZE:
        raise ObjectTooLargeError(f"对象体积 {total_size} 超出分片复制上限")
    return part_size


def _to_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _is_not_found(exc: ClientError) -> bool:
    err = exc.response.get("Error", {})
    code = str(err.get("Code", ""))
    http_status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
    return code in ("404", "NotFound", "NoSuchKey", "NoSuchUpload") or http_status == 404


def _map_error(exc: Exception) -> Exception:
    if isinstance(exc, (ObjectNotFoundError, ObjectTooLargeError, ObjectStoreError)):
        return exc
    if isinstance(exc, ClientError):
        if _is_not_found(exc):
            return ObjectNotFoundError("not found")
        err = exc.response.get("Error", {})
        code = err.get("Code", "S3Error")
        msg = err.get("Message", str(exc))
        return ObjectStoreError(f"{code}: {msg}")
    if isinstance(exc, BotoCoreError):
        return ObjectStoreError(str(exc))
    return exc


def _build_s3_client(
    *,
    endpoint: str,
    region: str,
    access_key: str,
    secret_key: str,
    path_style: bool,
) -> Any:
    boto_cfg = BotoConfig(
        region_name=region,
        signature_version="s3v4",
        s3={"addressing_style": "path" if path_style else "virtual"},
        request_checksum_calculation="when_required",
        response_checksum_validation="when_required",
        connect_timeout=10,
        read_timeout=60,
        retries={"max_attempts": 3, "mode": "standard"},
    )
    return boto3.client(
        "s3",
        endpoint_url=endpoint,
        aws_access_key_id=access_key,
        aws_secret_access_key=secret_key,
        config=boto_cfg,
    )


class TOSStore:
    """火山引擎 TOS / S3 兼容存储实现。"""

    def __init__(
        self,
        cfg: Config,
        *,
        client: Any | None = None,
        presign_client: Any | None = None,
    ) -> None:
        self._bucket = cfg.bucket
        self._root = cfg.root_prefix
        self._client = client or _build_s3_client(
            endpoint=cfg.endpoint,
            region=cfg.region,
            access_key=cfg.access_key,
            secret_key=cfg.secret_key,
            path_style=cfg.path_style,
        )
        if presign_client is not None:
            self._presign_client = presign_client
        elif cfg.public_endpoint and cfg.public_endpoint != cfg.endpoint:
            self._presign_client = _build_s3_client(
                endpoint=cfg.public_endpoint,
                region=cfg.region,
                access_key=cfg.access_key,
                secret_key=cfg.secret_key,
                path_style=cfg.path_style,
            )
        else:
            self._presign_client = self._client

    def _full(self, path: str) -> str:
        return self._root + path

    def _rel(self, key: str) -> str:
        return trim_root(self._root, key)

    def check_bucket(self) -> None:
        try:
            self._client.head_bucket(Bucket=self._bucket)
        except Exception as exc:
            raise ObjectStoreError(
                f"无法访问桶 {self._bucket} (检查端点/区域/密钥/桶名): {_map_error(exc)}"
            ) from exc

    # ---------- listing / object ops ----------

    def list(
        self,
        directory: str,
        *,
        recursive: bool = False,
        max_keys: int = 200,
        cont_token: str = "",
    ) -> tuple[list[Entry], str]:
        kwargs: dict[str, Any] = {"Bucket": self._bucket, "MaxKeys": max_keys}
        prefix = self._root + ensure_slash(directory)
        if prefix:
            kwargs["Prefix"] = prefix
        if cont_token:
            kwargs["ContinuationToken"] = cont_token
        if not recursive:
            kwargs["Delimiter"] = "/"

        try:
            out = self._client.list_objects_v2(**kwargs)
        except Exception as exc:
            raise _map_error(exc) from exc

        entries: list[Entry] = []
        for cp in out.get("CommonPrefixes") or []:
            raw_prefix = cp.get("Prefix")
            if not raw_prefix:
                continue
            rel = self._rel(raw_prefix).rstrip("/")
            if not rel:
                continue
            entries.append(Entry(name=base_name(rel), path=rel, is_dir=True))

        for obj in out.get("Contents") or []:
            raw_key = obj.get("Key")
            if not raw_key or raw_key.endswith("/"):
                continue
            rel = self._rel(raw_key)
            entries.append(
                Entry(
                    name=base_name(rel),
                    path=rel,
                    is_dir=False,
                    size=int(obj.get("Size", 0)),
                    mtime=_to_utc(obj.get("LastModified")),
                )
            )

        next_token = ""
        if out.get("IsTruncated") and out.get("NextContinuationToken"):
            next_token = str(out["NextContinuationToken"])
        return entries, next_token

    def head(self, path: str) -> FileInfo:
        try:
            out = self._client.head_object(Bucket=self._bucket, Key=self._full(path))
        except Exception as exc:
            raise _map_error(exc) from exc
        raw_meta = out.get("Metadata") or {}
        meta = {str(k).lower(): str(v) for k, v in raw_meta.items()}
        return FileInfo(
            path=path,
            size=int(out.get("ContentLength", 0)),
            etag=str(out.get("ETag", "")),
            content_type=str(out.get("ContentType", "")),
            mtime=_to_utc(out.get("LastModified")),
            metadata=meta,
        )

    def exists(self, path: str) -> bool:
        try:
            self.head(path)
            return True
        except ObjectNotFoundError:
            return False

    def delete(self, path: str) -> None:
        try:
            self._client.delete_object(Bucket=self._bucket, Key=self._full(path))
        except Exception as exc:
            raise _map_error(exc) from exc

    def delete_prefix(self, directory: str, max_items: int) -> int:
        prefix = self._root + ensure_slash(directory)
        deleted = 0
        while deleted < max_items:
            remaining = max_items - deleted
            try:
                out = self._client.list_objects_v2(
                    Bucket=self._bucket,
                    Prefix=prefix,
                    MaxKeys=min(1000, remaining),
                )
            except Exception as exc:
                raise _map_error(exc) from exc

            contents = out.get("Contents") or []
            if not contents:
                break

            objs = [{"Key": o["Key"]} for o in contents[:remaining] if o.get("Key")]
            if not objs:
                break

            try:
                dout = self._client.delete_objects(
                    Bucket=self._bucket,
                    Delete={"Objects": objs, "Quiet": True},
                )
            except Exception as exc:
                raise _map_error(exc) from exc

            errs = dout.get("Errors") or []
            deleted += len(objs) - len(errs)
            if errs:
                first = errs[0]
                raise ObjectStoreError(
                    f"删除 {first.get('Key', '?')} 失败 (已删除 {deleted} 个): {first.get('Message', 'unknown error')}"
                )
        return deleted

    def copy(self, src: str, dst: str) -> None:
        src_key, dst_key = self._full(src), self._full(dst)
        fi = self.head(src)
        copy_source = {"Bucket": self._bucket, "Key": src_key}

        if fi.size <= DIRECT_PUT_MAX:
            try:
                self._client.copy_object(
                    Bucket=self._bucket,
                    Key=dst_key,
                    CopySource=copy_source,
                )
            except Exception as exc:
                raise _map_error(exc) from exc
            return

        mpu_kwargs: dict[str, Any] = {"Bucket": self._bucket, "Key": dst_key}
        if fi.content_type:
            mpu_kwargs["ContentType"] = fi.content_type
        if fi.metadata:
            mpu_kwargs["Metadata"] = dict(fi.metadata)

        try:
            mpu = self._client.create_multipart_upload(**mpu_kwargs)
        except Exception as exc:
            raise _map_error(exc) from exc

        upload_id = str(mpu["UploadId"])
        part_size = calc_copy_part_size(fi.size)
        parts: list[dict[str, Any]] = []
        offset = 0
        part_num = 1
        try:
            while offset < fi.size:
                length = min(part_size, fi.size - offset)
                out = self._client.upload_part_copy(
                    Bucket=self._bucket,
                    Key=dst_key,
                    UploadId=upload_id,
                    PartNumber=part_num,
                    CopySource=copy_source,
                    CopySourceRange=f"bytes={offset}-{offset + length - 1}",
                )
                etag = (out.get("CopyPartResult") or {}).get("ETag")
                if not etag:
                    raise ObjectStoreError(f"分片复制第 {part_num} 片未返回 ETag")
                parts.append({"PartNumber": part_num, "ETag": etag})
                offset += length
                part_num += 1

            self._client.complete_multipart_upload(
                Bucket=self._bucket,
                Key=dst_key,
                UploadId=upload_id,
                MultipartUpload={"Parts": parts},
            )
        except Exception as exc:
            try:
                self._client.abort_multipart_upload(
                    Bucket=self._bucket, Key=dst_key, UploadId=upload_id
                )
            except Exception:
                pass
            raise _map_error(exc) from exc

    # ---------- small inline objects ----------

    def put_bytes(
        self,
        path: str,
        data: bytes,
        *,
        content_type: str = "text/plain; charset=utf-8",
        metadata: dict[str, str] | None = None,
    ) -> FileInfo:
        kwargs: dict[str, Any] = {
            "Bucket": self._bucket,
            "Key": self._full(path),
            "Body": data,
            "ContentType": content_type or "application/octet-stream",
        }
        if metadata:
            kwargs["Metadata"] = {k.lower(): v for k, v in metadata.items() if v}
        try:
            out = self._client.put_object(**kwargs)
        except Exception as exc:
            raise _map_error(exc) from exc
        return FileInfo(
            path=path,
            size=len(data),
            etag=str(out.get("ETag", "")),
            content_type=kwargs["ContentType"],
            mtime=datetime.now(timezone.utc),
            metadata=kwargs.get("Metadata", {}),
        )

    def get_bytes(self, path: str, *, max_bytes: int) -> tuple[bytes, FileInfo]:
        fi = self.head(path)
        if fi.size > max_bytes:
            raise ObjectTooLargeError(
                f"文件体积 ({fi.size} B) 超出内联读取上限 ({max_bytes} B)，请改用 get_download_url 直链下载"
            )
        try:
            out = self._client.get_object(Bucket=self._bucket, Key=self._full(path))
            body = out["Body"]
            try:
                data = body.read(max_bytes + 1)
            finally:
                body.close()
        except Exception as exc:
            raise _map_error(exc) from exc
        if len(data) > max_bytes:
            raise ObjectTooLargeError(f"文件体积超出内联读取上限 ({max_bytes} B)")
        return data, fi

    # ---------- presigning ----------

    def presign_get(
        self,
        path: str,
        ttl_seconds: int,
        *,
        content_disposition: str = "",
    ) -> str:
        params: dict[str, Any] = {"Bucket": self._bucket, "Key": self._full(path)}
        if content_disposition:
            params["ResponseContentDisposition"] = content_disposition
        try:
            return str(
                self._presign_client.generate_presigned_url(
                    "get_object",
                    Params=params,
                    ExpiresIn=ttl_seconds,
                )
            )
        except Exception as exc:
            raise _map_error(exc) from exc

    def presign_put(
        self,
        path: str,
        ttl_seconds: int,
        *,
        content_type: str = "",
        content_length: int | None = None,
        metadata: dict[str, str] | None = None,
    ) -> str:
        params: dict[str, Any] = {"Bucket": self._bucket, "Key": self._full(path)}
        if content_type:
            params["ContentType"] = content_type
        if content_length is not None and content_length >= 0:
            params["ContentLength"] = content_length
        if metadata:
            clean_meta = {k.lower(): v for k, v in metadata.items() if v}
            if clean_meta:
                params["Metadata"] = clean_meta
        try:
            return str(
                self._presign_client.generate_presigned_url(
                    "put_object",
                    Params=params,
                    ExpiresIn=ttl_seconds,
                )
            )
        except Exception as exc:
            raise _map_error(exc) from exc

    # ---------- multipart ----------

    def create_mpu(
        self,
        path: str,
        *,
        content_type: str = "",
        metadata: dict[str, str] | None = None,
    ) -> str:
        kwargs: dict[str, Any] = {"Bucket": self._bucket, "Key": self._full(path)}
        if content_type:
            kwargs["ContentType"] = content_type
        if metadata:
            clean_meta = {k.lower(): v for k, v in metadata.items() if v}
            if clean_meta:
                kwargs["Metadata"] = clean_meta
        try:
            out = self._client.create_multipart_upload(**kwargs)
        except Exception as exc:
            raise _map_error(exc) from exc
        return str(out["UploadId"])

    def presign_part(
        self,
        path: str,
        upload_id: str,
        part_number: int,
        ttl_seconds: int,
    ) -> str:
        try:
            return str(
                self._presign_client.generate_presigned_url(
                    "upload_part",
                    Params={
                        "Bucket": self._bucket,
                        "Key": self._full(path),
                        "UploadId": upload_id,
                        "PartNumber": part_number,
                    },
                    ExpiresIn=ttl_seconds,
                )
            )
        except Exception as exc:
            raise _map_error(exc) from exc

    def list_parts(self, path: str, upload_id: str) -> list[PartInfo]:
        parts: list[PartInfo] = []
        marker: int | None = None
        while True:
            kwargs: dict[str, Any] = {
                "Bucket": self._bucket,
                "Key": self._full(path),
                "UploadId": upload_id,
                "MaxParts": 1000,
            }
            if marker is not None:
                kwargs["PartNumberMarker"] = marker
            try:
                out = self._client.list_parts(**kwargs)
            except Exception as exc:
                raise _map_error(exc) from exc
            for p in out.get("Parts") or []:
                parts.append(
                    PartInfo(
                        number=int(p.get("PartNumber", 0)),
                        size=int(p.get("Size", 0)),
                        etag=str(p.get("ETag", "")),
                    )
                )
            if out.get("IsTruncated") and out.get("NextPartNumberMarker") is not None:
                marker = int(out["NextPartNumberMarker"])
                continue
            return parts

    def complete_mpu(self, path: str, upload_id: str, parts: list[tuple[int, str]]) -> None:
        payload = [{"PartNumber": num, "ETag": etag} for num, etag in parts]
        try:
            self._client.complete_multipart_upload(
                Bucket=self._bucket,
                Key=self._full(path),
                UploadId=upload_id,
                MultipartUpload={"Parts": payload},
            )
        except Exception as exc:
            raise _map_error(exc) from exc

    def abort_mpu(self, path: str, upload_id: str) -> None:
        try:
            self._client.abort_multipart_upload(
                Bucket=self._bucket,
                Key=self._full(path),
                UploadId=upload_id,
            )
        except Exception as exc:
            raise _map_error(exc) from exc

    def list_mpus(self, directory: str = "") -> list[PendingUpload]:
        uploads: list[PendingUpload] = []
        prefix = self._root + ensure_slash(directory)
        key_marker: str | None = None
        upload_id_marker: str | None = None
        pages = 0
        while pages < 100:
            kwargs: dict[str, Any] = {"Bucket": self._bucket, "MaxUploads": 1000}
            if prefix:
                kwargs["Prefix"] = prefix
            if key_marker:
                kwargs["KeyMarker"] = key_marker
            if upload_id_marker:
                kwargs["UploadIdMarker"] = upload_id_marker
            try:
                out = self._client.list_multipart_uploads(**kwargs)
            except Exception as exc:
                raise _map_error(exc) from exc
            for u in out.get("Uploads") or []:
                uploads.append(
                    PendingUpload(
                        path=self._rel(str(u.get("Key", ""))),
                        upload_id=str(u.get("UploadId", "")),
                        initiated=_to_utc(u.get("Initiated")),
                    )
                )
            pages += 1
            if out.get("IsTruncated") and out.get("NextKeyMarker"):
                key_marker = str(out["NextKeyMarker"])
                upload_id_marker = str(out.get("NextUploadIdMarker", "")) or None
                continue
            break
        return uploads

    def usage(self, max_objects: int = 200_000) -> tuple[int, int, bool]:
        objects = 0
        total_bytes = 0
        truncated = False
        token: str | None = None
        pages = 0
        while True:
            kwargs: dict[str, Any] = {"Bucket": self._bucket, "MaxKeys": 1000}
            if self._root:
                kwargs["Prefix"] = self._root
            if token:
                kwargs["ContinuationToken"] = token
            try:
                out = self._client.list_objects_v2(**kwargs)
            except Exception as exc:
                raise _map_error(exc) from exc
            for o in out.get("Contents") or []:
                key = str(o.get("Key", ""))
                if key.endswith("/"):
                    continue
                objects += 1
                total_bytes += int(o.get("Size", 0))
            pages += 1
            if not out.get("IsTruncated") or not out.get("NextContinuationToken"):
                break
            if objects >= max_objects or pages >= 200:
                truncated = True
                break
            token = str(out["NextContinuationToken"])
        return objects, total_bytes, truncated
