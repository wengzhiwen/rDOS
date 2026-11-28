"""对象存储抽象接口与领域模型。"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Protocol


class ObjectNotFoundError(Exception):
    """对象或分片上传会话不存在。"""


class ObjectTooLargeError(Exception):
    """对象超出允许读取或上传的大小限制。"""


class ObjectStoreError(Exception):
    """底层对象存储返回业务或网络错误。"""


@dataclass(frozen=True)
class Entry:
    name: str
    path: str
    is_dir: bool
    size: int = 0
    mtime: datetime | None = None


@dataclass(frozen=True)
class FileInfo:
    path: str
    size: int
    etag: str
    content_type: str
    mtime: datetime | None = None
    metadata: dict[str, str] = field(default_factory=dict)

    @property
    def sha256(self) -> str:
        return self.metadata.get("sha256", "")


@dataclass(frozen=True)
class PartInfo:
    number: int
    size: int
    etag: str


@dataclass(frozen=True)
class PendingUpload:
    path: str
    upload_id: str
    initiated: datetime | None = None
    tracked: bool = False
    grant_id: str = ""
    expires_at: datetime | None = None


class ObjectStore(Protocol):
    """对象存储后端协议；所有路径均为服务根相对路径，实现层自动拼接 root_prefix。"""

    def check_bucket(self) -> None: ...

    def list(
        self,
        directory: str,
        *,
        recursive: bool = False,
        max_keys: int = 200,
        cont_token: str = "",
    ) -> tuple[list[Entry], str]: ...

    def head(self, path: str) -> FileInfo: ...

    def exists(self, path: str) -> bool: ...

    def delete(self, path: str) -> None: ...

    def delete_prefix(self, directory: str, max_items: int) -> int: ...

    def copy(self, src: str, dst: str) -> None: ...

    def put_bytes(
        self,
        path: str,
        data: bytes,
        *,
        content_type: str = "text/plain; charset=utf-8",
        metadata: dict[str, str] | None = None,
    ) -> FileInfo: ...

    def get_bytes(self, path: str, *, max_bytes: int) -> tuple[bytes, FileInfo]: ...

    def presign_get(
        self,
        path: str,
        ttl_seconds: int,
        *,
        content_disposition: str = "",
    ) -> str: ...

    def presign_put(
        self,
        path: str,
        ttl_seconds: int,
        *,
        content_type: str = "",
        content_length: int | None = None,
        metadata: dict[str, str] | None = None,
    ) -> str: ...

    def create_mpu(
        self,
        path: str,
        *,
        content_type: str = "",
        metadata: dict[str, str] | None = None,
    ) -> str: ...

    def presign_part(
        self,
        path: str,
        upload_id: str,
        part_number: int,
        ttl_seconds: int,
    ) -> str: ...

    def list_parts(self, path: str, upload_id: str) -> list[PartInfo]: ...

    def complete_mpu(self, path: str, upload_id: str, parts: list[tuple[int, str]]) -> None: ...

    def abort_mpu(self, path: str, upload_id: str) -> None: ...

    def list_mpus(self, directory: str = "") -> list[PendingUpload]: ...

    def usage(self, max_objects: int = 200_000) -> tuple[int, int, bool]: ...
