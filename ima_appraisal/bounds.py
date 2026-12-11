"""Bounded, thread-safe in-memory collections.

These primitives are the single enforcement point for the memory ceilings
required of measurement events, file digests, policy versions and pending
appraisal records.  Once a capacity is reached the oldest entry is evicted
(optionally folded into an accumulator via ``on_evict``) or the caller is
rejected, so growth can never exceed the configured bound.
"""

from __future__ import annotations

import threading
from collections import OrderedDict, deque
from collections.abc import Callable, Iterator
from typing import Generic, TypeVar

from .errors import CapacityError

T = TypeVar("T")
K = TypeVar("K")
V = TypeVar("V")


class BoundedRingBuffer(Generic[T]):
    """Fixed-capacity FIFO ring with an eviction callback.

    The callback (for example a hash-chain accumulator) runs while the
    internal lock is held, so no eviction can be missed or reordered.
    """

    def __init__(self, capacity: int, on_evict: Callable[[T], None] | None = None) -> None:
        if capacity <= 0:
            raise ValueError("capacity must be positive")
        self._capacity = capacity
        self._items: deque[T] = deque()
        self._on_evict = on_evict
        self._lock = threading.RLock()

    @property
    def capacity(self) -> int:
        return self._capacity

    def append(self, item: T) -> None:
        with self._lock:
            if len(self._items) >= self._capacity:
                evicted = self._items.popleft()
                if self._on_evict is not None:
                    self._on_evict(evicted)
            self._items.append(item)

    def snapshot(self) -> list[T]:
        with self._lock:
            return list(self._items)

    def newest(self) -> T | None:
        with self._lock:
            return self._items[-1] if self._items else None

    def oldest(self) -> T | None:
        with self._lock:
            return self._items[0] if self._items else None

    def __len__(self) -> int:
        with self._lock:
            return len(self._items)

    def __iter__(self) -> Iterator[T]:
        return iter(self.snapshot())


class BoundedLRU(Generic[K, V]):
    """Fixed-capacity LRU mapping.

    ``put`` evicts the least recently used entry when full.  ``admit``
    instead rejects an insert with :class:`CapacityError` once the bound is
    reached, which is used for fail-closed pending-record accounting.
    """

    def __init__(self, capacity: int) -> None:
        if capacity <= 0:
            raise ValueError("capacity must be positive")
        self._capacity = capacity
        self._items: OrderedDict[K, V] = OrderedDict()
        self._lock = threading.RLock()

    @property
    def capacity(self) -> int:
        return self._capacity

    def put(self, key: K, value: V) -> V | None:
        """Insert/update, evicting the LRU entry; return the evicted value."""
        with self._lock:
            evicted: V | None = None
            if key in self._items:
                self._items.move_to_end(key)
            elif len(self._items) >= self._capacity:
                _evicted_key, evicted = self._items.popitem(last=False)
            self._items[key] = value
            return evicted

    def admit(self, key: K, value: V) -> None:
        """Insert without eviction; fail closed when the bound is reached."""
        with self._lock:
            if key in self._items:
                self._items.move_to_end(key)
                self._items[key] = value
                return
            if len(self._items) >= self._capacity:
                raise CapacityError(f"bounded LRU of {self._capacity} entries is full")
            self._items[key] = value

    def get(self, key: K, default: V | None = None) -> V | None:
        with self._lock:
            if key not in self._items:
                return default
            self._items.move_to_end(key)
            return self._items[key]

    def peek(self, key: K, default: V | None = None) -> V | None:
        """Read without changing recency order (used by append-only logs)."""
        with self._lock:
            return self._items.get(key, default)

    def peek_unlocked(self, key: K, default: V | None = None) -> V | None:
        """Read without locking; only for callers holding an outer lock."""
        return self._items.get(key, default)

    def remove(self, key: K) -> V | None:
        with self._lock:
            return self._items.pop(key, None)

    def remove_prefix(self, prefix: str) -> int:
        """Remove every string key starting with ``prefix``; returns the count."""
        with self._lock:
            victims = [key for key in self._items if isinstance(key, str) and key.startswith(prefix)]
            for key in victims:
                del self._items[key]
            return len(victims)

    def keys(self) -> list[K]:
        with self._lock:
            return list(self._items.keys())

    def values(self) -> list[V]:
        with self._lock:
            return list(self._items.values())

    def items(self) -> list[tuple[K, V]]:
        with self._lock:
            return list(self._items.items())

    def __contains__(self, key: K) -> bool:
        with self._lock:
            return key in self._items

    def __len__(self) -> int:
        with self._lock:
            return len(self._items)

    def clear(self) -> None:
        with self._lock:
            self._items.clear()
