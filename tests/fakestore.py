"""高保真内存 ObjectStore 实现（用于单元测试与 ASGI 集成测试）。"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from rdos.objectstore import (
    Entry,
    FileInfo,
    ObjectNotFoundError,
    ObjectTooLargeError,
    PartInfo,
    PendingUpload,
)
from rdos.paths import base_name, ensure_slash


@dataclass
class _FakeObject:
    data: bytes
    content_type: str = "application/octet-stream"
    etag: str = '"fake-etag"'
    mtime: datetime = field(default_factory=lambda: datetime(2026, 1, 1, tzinfo=timezone.utc))
    metadata: dict[str, str] = field(default_factory=dict)


@dataclass
class _FakeMPU:
    path: str
    content_type: str = ""
    metadata: dict[str, str] = field(default_factory=dict)
    initiated: datetime = field(default_factory=lambda: datetime(2026, 1, 1, tzinfo=timezone.utc))
    parts: dict[int, tuple[int, str]] = field(default_factory=dict)  # part_num -> (size, etag)


class FakeObjectStore:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.objects: dict[str, _FakeObject] = {}
        self.mpus: dict[str, _FakeMPU] = {}
        self._mpu_seq = 0
        self.get_presigns: list[dict[str, Any]] = []
        self.put_presigns: list[dict[str, Any]] = []
        self.part_presigns: list[dict[str, Any]] = []
        self.fail_head_once: bool = False
        self.bucket_healthy: bool = True

    def seed(
        self,
        path: str,
        data: bytes | int = b"hello",
        *,
        content_type: str = "application/octet-stream",
        metadata: dict[str, str] | None = None,
    ) -> None:
        payload = (b"x" * data) if isinstance(data, int) else data
        with self._lock:
            self.objects[path] = _FakeObject(
                data=payload,
                content_type=content_type,
                metadata=dict(metadata or {}),
            )

    def seed_part(self, upload_id: str, part_number: int, size: int, etag: str) -> None:
        with self._lock:
            self.mpus[upload_id].parts[part_number] = (size, etag)

    def check_bucket(self) -> None:
        if not self.bucket_healthy:
            raise RuntimeError("bucket unreachable")

    def list(
        self,
        directory: str,
        *,
        recursive: bool = False,
        max_keys: int = 200,
        cont_token: str = "",
    ) -> tuple[list[Entry], str]:
        with self._lock:
            prefix = ensure_slash(directory)
            keys = sorted(k for k in self.objects if k.startswith(prefix))
            entries_map: dict[str, Entry] = {}
            for k in keys:
                rel = k[len(prefix) :]
                if not rel:
                    continue
                if recursive:
                    if k.endswith("/"):
                        continue
                    obj = self.objects[k]
                    entries_map[k] = Entry(
                        name=base_name(k), path=k, is_dir=False, size=len(obj.data), mtime=obj.mtime
                    )
                elif "/" in rel:
                    sub = rel.split("/", 1)[0]
                    p = (prefix + sub).rstrip("/")
                    entries_map[p + "/"] = Entry(name=sub, path=p, is_dir=True)
                else:
                    if k.endswith("/"):
                        continue
                    obj = self.objects[k]
                    entries_map[k] = Entry(
                        name=rel, path=k, is_dir=False, size=len(obj.data), mtime=obj.mtime
                    )
            ordered = sorted(entries_map.values(), key=lambda e: (not e.is_dir, e.path))
            start = int(cont_token) if cont_token else 0
            page = ordered[start : start + max_keys]
            next_tok = str(start + max_keys) if (start + max_keys) < len(ordered) else ""
            return page, next_tok

    def head(self, path: str) -> FileInfo:
        with self._lock:
            if self.fail_head_once:
                self.fail_head_once = False
                raise RuntimeError("transient head error")
            obj = self.objects.get(path)
            if obj is None:
                raise ObjectNotFoundError("not found")
            return FileInfo(
                path=path,
                size=len(obj.data),
                etag=obj.etag,
                content_type=obj.content_type,
                mtime=obj.mtime,
                metadata=dict(obj.metadata),
            )

    def exists(self, path: str) -> bool:
        with self._lock:
            return path in self.objects

    def delete(self, path: str) -> None:
        with self._lock:
            self.objects.pop(path, None)

    def delete_prefix(self, directory: str, max_items: int) -> int:
        with self._lock:
            prefix = ensure_slash(directory)
            targets = sorted(k for k in self.objects if k.startswith(prefix))[:max_items]
            for k in targets:
                del self.objects[k]
            return len(targets)

    def copy(self, src: str, dst: str) -> None:
        with self._lock:
            obj = self.objects.get(src)
            if obj is None:
                raise ObjectNotFoundError("not found")
            self.objects[dst] = _FakeObject(
                data=obj.data,
                content_type=obj.content_type,
                etag=obj.etag,
                mtime=obj.mtime,
                metadata=dict(obj.metadata),
            )

    def put_bytes(
        self,
        path: str,
        data: bytes,
        *,
        content_type: str = "text/plain; charset=utf-8",
        metadata: dict[str, str] | None = None,
    ) -> FileInfo:
        with self._lock:
            obj = _FakeObject(
                data=data,
                content_type=content_type,
                etag='"inline-etag"',
                metadata=dict(metadata or {}),
            )
            self.objects[path] = obj
            return FileInfo(
                path=path,
                size=len(data),
                etag=obj.etag,
                content_type=obj.content_type,
                mtime=obj.mtime,
                metadata=dict(obj.metadata),
            )

    def get_bytes(self, path: str, *, max_bytes: int) -> tuple[bytes, FileInfo]:
        fi = self.head(path)
        if fi.size > max_bytes:
            raise ObjectTooLargeError("too large")
        with self._lock:
            return self.objects[path].data, fi

    def presign_get(self, path: str, ttl_seconds: int, *, content_disposition: str = "") -> str:
        with self._lock:
            self.get_presigns.append({"path": path, "ttl": ttl_seconds, "cd": content_disposition})
            return f"https://fake-tos.example.com/get/{path}"

    def presign_put(
        self,
        path: str,
        ttl_seconds: int,
        *,
        content_type: str = "",
        content_length: int | None = None,
        metadata: dict[str, str] | None = None,
    ) -> str:
        with self._lock:
            self.put_presigns.append(
                {
                    "path": path,
                    "ttl": ttl_seconds,
                    "content_type": content_type,
                    "content_length": content_length,
                    "metadata": dict(metadata or {}),
                }
            )
            return f"https://fake-tos.example.com/put/{path}"

    def create_mpu(
        self,
        path: str,
        *,
        content_type: str = "",
        metadata: dict[str, str] | None = None,
    ) -> str:
        with self._lock:
            self._mpu_seq += 1
            uid = f"mpu-{self._mpu_seq}"
            self.mpus[uid] = _FakeMPU(
                path=path,
                content_type=content_type,
                metadata=dict(metadata or {}),
            )
            return uid

    def presign_part(self, path: str, upload_id: str, part_number: int, ttl_seconds: int) -> str:
        with self._lock:
            if upload_id not in self.mpus:
                raise ObjectNotFoundError("no such upload")
            self.part_presigns.append({"path": path, "upload_id": upload_id, "part": part_number})
            return f"https://fake-tos.example.com/part/{upload_id}/{part_number}"

    def list_parts(self, path: str, upload_id: str) -> list[PartInfo]:
        with self._lock:
            m = self.mpus.get(upload_id)
            if m is None or m.path != path:
                raise ObjectNotFoundError("no such upload")
            return [
                PartInfo(number=n, size=sz, etag=et)
                for n, (sz, et) in sorted(m.parts.items())
            ]

    def complete_mpu(self, path: str, upload_id: str, parts: list[tuple[int, str]]) -> None:
        with self._lock:
            m = self.mpus.get(upload_id)
            if m is None or m.path != path:
                raise ObjectNotFoundError("no such upload")
            total = sum(m.parts.get(n, (0, ""))[0] for n, _ in parts)
            del self.mpus[upload_id]
            self.objects[path] = _FakeObject(
                data=b"0" * total,
                content_type=m.content_type or "application/octet-stream",
                etag=f'"merged-{len(parts)}"',
                metadata=dict(m.metadata),
            )

    def abort_mpu(self, path: str, upload_id: str) -> None:
        with self._lock:
            m = self.mpus.get(upload_id)
            if m is None or m.path != path:
                raise ObjectNotFoundError("no such upload")
            del self.mpus[upload_id]

    def list_mpus(self, directory: str = "") -> list[PendingUpload]:
        with self._lock:
            prefix = ensure_slash(directory)
            return [
                PendingUpload(path=m.path, upload_id=uid, initiated=m.initiated)
                for uid, m in self.mpus.items()
                if not prefix or m.path.startswith(prefix)
            ]

    def usage(self, max_objects: int = 200_000) -> tuple[int, int, bool]:
        with self._lock:
            return len(self.objects), sum(len(o.data) for o in self.objects.values()), False
