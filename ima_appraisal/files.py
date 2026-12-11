"""Versioned file content store with per-path locks and bounded digests."""

from __future__ import annotations

import threading
from dataclasses import dataclass

from .bounds import BoundedLRU
from .digest import content_digest
from .errors import IMABaseError


class FileNotFound(IMABaseError):
    """The managed file does not exist."""


@dataclass(frozen=True)
class FileVersion:
    path: str
    version: int
    content_digest: str
    size: int


class ManagedFile:
    """A single managed file: immutable versioned content and a path lock."""

    def __init__(self, path: str, initial_content: bytes) -> None:
        self.path = path
        self.lock = threading.RLock()
        first = FileVersion(
            path=path,
            version=1,
            content_digest=content_digest(initial_content),
            size=len(initial_content),
        )
        self._history = BoundedLRU[int, FileVersion](capacity=16)
        self._history.put(first.version, first)
        self._content: BoundedLRU[int, bytes] = BoundedLRU(capacity=16)
        self._content.put(first.version, initial_content)
        self._current_version = 1
        self._snapshot = (first, initial_content)

    @property
    def current_version(self) -> FileVersion:
        return self._history.peek_unlocked(self._current_version)  # type: ignore[return-value]

    def replace(self, content: bytes) -> FileVersion:
        """Install new content; prior versions remain only for traceability."""
        with self.lock:
            new_number = self._current_version + 1
            version = FileVersion(
                path=self.path,
                version=new_number,
                content_digest=content_digest(content),
                size=len(content),
            )
            self._content.put(new_number, content)
            self._history.put(new_number, version)
            self._current_version = new_number
            self._snapshot = (version, content)
            return version

    def read_current(self) -> tuple[bytes, FileVersion]:
        with self.lock:
            return self._read_current_locked()

    def _read_current_locked(self) -> tuple[bytes, FileVersion]:
        return self._snapshot[1], self._snapshot[0]

    def read_current_unlocked(self) -> tuple[bytes, FileVersion]:
        """Read without acquiring the path lock (caller must hold it)."""
        return self._snapshot[1], self._snapshot[0]

    def read_version(self, version_number: int) -> tuple[bytes, FileVersion]:
        with self.lock:
            version = self._history.peek(version_number)
            if version is None:
                raise FileNotFound(f"{self.path} version {version_number} is no longer retained")
            content = self._content.peek(version_number)
            if content is None:
                raise FileNotFound(f"{self.path} version {version_number} content was evicted")
            return content, version

    def digest_version(self, version_number: int) -> FileVersion:
        version = self._history.peek(version_number)
        if version is None:
            raise FileNotFound(f"{self.path} version {version_number} is unknown")
        return version

    def history(self) -> list[FileVersion]:
        return [self._history.peek(key) for key in sorted(self._history.keys())]  # type: ignore[return-value]


class FileStore:
    """Bounded registry of managed files and their digest/version records."""

    def __init__(self, max_files: int = 4096) -> None:
        self._files = BoundedLRU[str, ManagedFile](capacity=max_files)
        self._registry_lock = threading.RLock()

    @property
    def capacity(self) -> int:
        return self._files.capacity

    def create(self, path: str, content: bytes) -> FileVersion:
        with self._registry_lock:
            if path in self._files:
                raise IMABaseError(f"{path} already exists")
            managed = ManagedFile(path, content)
            self._files.put(path, managed)
            return managed.current_version

    def get(self, path: str) -> ManagedFile:
        managed = self._files.peek(path)
        if managed is None:
            raise FileNotFound(path)
        return managed

    def contains(self, path: str) -> bool:
        return path in self._files

    def replace(self, path: str, content: bytes) -> FileVersion:
        return self.get(path).replace(content)

    def current_digest(self, path: str) -> FileVersion:
        return self.get(path).current_version

    def read(self, path: str) -> tuple[bytes, FileVersion]:
        return self.get(path).read_current()

    def paths(self) -> list[str]:
        return sorted(self._files.keys())

    def __len__(self) -> int:
        return len(self._files)
