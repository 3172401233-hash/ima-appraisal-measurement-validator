"""Tamper-evident, bounded measurement log.

Events are hash-chained (PCR-style).  The in-memory ring is bounded; when an
event is evicted its hash is folded into a permanent accumulator anchor, so
the full history stays verifiable while memory usage has a hard ceiling.
A separate bounded index keeps the latest event per file path.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, replace
from enum import Enum

from .bounds import BoundedLRU, BoundedRingBuffer
from .digest import canonical_json, link_hash
from .errors import IMABaseError, StaleMeasurementError

GENESIS_ANCHOR = "0" * 64


class MeasurementState(str, Enum):
    VALID = "valid"
    STALE = "stale"
    ABORTED = "aborted"


@dataclass(frozen=True)
class MeasurementEvent:
    event_id: int
    path: str
    content_digest: str
    file_version: int
    policy_generation: int
    policy_sequence: int
    ruleset_digest: str
    state: MeasurementState
    supersedes_event_id: int | None
    boot_epoch: int
    node_id: str
    prev_anchor: str
    anchor: str

    def chain_payload(self) -> str:
        return canonical_json(
            {
                "event_id": self.event_id,
                "path": self.path,
                "content_digest": self.content_digest,
                "file_version": self.file_version,
                "policy_generation": self.policy_generation,
                "policy_sequence": self.policy_sequence,
                "ruleset_digest": self.ruleset_digest,
                "state": self.state.value,
                "supersedes_event_id": self.supersedes_event_id,
                "boot_epoch": self.boot_epoch,
                "node_id": self.node_id,
            }
        )

    def with_state(self, state: MeasurementState) -> "MeasurementEvent":
        return replace(self, state=state)


class MeasurementLog:
    def __init__(self, capacity: int = 4096, latest_index_capacity: int = 2048) -> None:
        self._lock = threading.RLock()
        self._anchor = GENESIS_ANCHOR
        self._next_id = 0
        self._ring = BoundedRingBuffer[MeasurementEvent](
            capacity=capacity, on_evict=self._fold_anchor
        )
        self._latest = BoundedLRU[str, int](capacity=latest_index_capacity)

    def _fold_anchor(self, event: MeasurementEvent) -> None:
        if event.anchor != link_hash(event.prev_anchor, event.chain_payload()):
            raise IMABaseError("measurement log integrity failure during eviction")
        self._anchor = event.anchor

    @property
    def capacity(self) -> int:
        return self._ring.capacity

    @property
    def head_anchor(self) -> str:
        with self._lock:
            newest = self._ring.newest()
            return newest.anchor if newest is not None else self._anchor

    def append(
        self,
        *,
        path: str,
        content_digest: str,
        file_version: int,
        policy_generation: int,
        policy_sequence: int,
        ruleset_digest: str,
        boot_epoch: int,
        node_id: str,
        state: MeasurementState = MeasurementState.VALID,
    ) -> MeasurementEvent:
        with self._lock:
            previous_latest = self._latest.peek(path)
            event_id = self._next_id
            self._next_id += 1
            prev_anchor = self.head_anchor
            event = MeasurementEvent(
                event_id=event_id,
                path=path,
                content_digest=content_digest,
                file_version=file_version,
                policy_generation=policy_generation,
                policy_sequence=policy_sequence,
                ruleset_digest=ruleset_digest,
                state=state,
                supersedes_event_id=previous_latest,
                boot_epoch=boot_epoch,
                node_id=node_id,
                prev_anchor=prev_anchor,
                anchor=GENESIS_ANCHOR,
            )
            event = replace(event, anchor=link_hash(prev_anchor, event.chain_payload()))
            self._ring.append(event)
            if state != MeasurementState.ABORTED:
                self._latest.put(path, event_id)
            return event

    def latest_for(self, path: str) -> MeasurementEvent | None:
        with self._lock:
            event_id = self._latest.peek(path)
            if event_id is None:
                return None
            for event in reversed(self._ring.snapshot()):
                if event.event_id == event_id:
                    return event
            return None

    def get(self, event_id: int) -> MeasurementEvent | None:
        with self._lock:
            for event in self._ring.snapshot():
                if event.event_id == event_id:
                    return event
            return None

    def events(self) -> list[MeasurementEvent]:
        return self._ring.snapshot()

    def mark_aborted(self, event: MeasurementEvent) -> MeasurementEvent:
        """Record a failed start without promoting it to the latest index."""
        with self._lock:
            previous_id = event.supersedes_event_id
            aborted = event.with_state(MeasurementState.ABORTED)
            retained: list[MeasurementEvent] = []
            for item in self._ring.snapshot():
                if item.event_id == event.event_id:
                    retained.append(aborted)
                else:
                    retained.append(item)
            # Restore the previous VALID event as latest (or clear the slot
            # when the aborted event was the first measurement of the path).
            if self._latest.peek(event.path) == event.event_id:
                if previous_id is not None and self.get(previous_id) is not None:
                    self._latest.put(event.path, previous_id)
                else:
                    self._latest.remove(event.path)
            self._rebuild_locked(retained)
            return aborted

    def _rebuild_locked(self, events: list[MeasurementEvent]) -> None:
        self._ring = BoundedRingBuffer[MeasurementEvent](
            capacity=self._ring.capacity, on_evict=self._fold_anchor
        )
        for event in events:
            self._ring.append(event)

    def invalidate_path(self, path: str) -> None:
        """Drop a path's latest pointer; retained history stays traceable."""
        with self._lock:
            self._latest.remove(path)

    def verify_chain(self) -> bool:
        """Recompute every retained link starting from the folded anchor."""
        with self._lock:
            anchor = self._anchor
            for event in self._ring.snapshot():
                if event.prev_anchor != anchor:
                    return False
                if event.anchor != link_hash(anchor, event.chain_payload()):
                    return False
                anchor = event.anchor
            return True

    def assert_matches(
        self,
        *,
        path: str,
        content_digest: str,
        policy_sequence: int,
        boot_epoch: int,
    ) -> MeasurementEvent:
        """Fail closed unless the latest measurement exactly matches state."""
        event = self.latest_for(path)
        if event is None:
            raise StaleMeasurementError(f"no measurement recorded for {path}")
        if event.state != MeasurementState.VALID:
            raise StaleMeasurementError(f"measurement for {path} is {event.state.value}")
        if event.content_digest != content_digest:
            raise StaleMeasurementError(
                f"measurement digest for {path} does not match current file"
            )
        if event.policy_sequence != policy_sequence:
            raise StaleMeasurementError(
                f"measurement policy sequence {event.policy_sequence} != live {policy_sequence}"
            )
        if event.boot_epoch != boot_epoch:
            raise StaleMeasurementError(
                f"measurement boot epoch {event.boot_epoch} != current {boot_epoch}"
            )
        return event

    def __len__(self) -> int:
        return len(self._ring)
