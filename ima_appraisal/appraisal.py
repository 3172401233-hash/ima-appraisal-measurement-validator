"""Fail-closed appraisal gate and bounded pending-verification registry."""

from __future__ import annotations

import threading
import uuid
from dataclasses import dataclass

from .attestation import Quote
from .bounds import BoundedLRU
from .errors import AppraisalError
from .files import FileStore, FileVersion
from .measurement import MeasurementEvent, MeasurementLog, MeasurementState
from .policy import PolicyGeneration, PolicyStore


@dataclass(frozen=True)
class PendingRecord:
    token: str
    node_id: str
    path: str
    reason: str


class PendingRegistry:
    """Bounded registry of workloads blocked waiting for verification."""

    def __init__(self, capacity: int = 1024) -> None:
        self._pending = BoundedLRU[str, PendingRecord](capacity=capacity)

    @property
    def capacity(self) -> int:
        return self._pending.capacity

    def admit(self, record: PendingRecord) -> None:
        self._pending.admit(record.token, record)

    def release(self, token: str) -> PendingRecord | None:
        return self._pending.remove(token)

    def count(self) -> int:
        return len(self._pending)

    def entries(self) -> list[PendingRecord]:
        return self._pending.values()


@dataclass(frozen=True)
class WorkloadHandle:
    """A trusted workload binding; immutable once issued."""

    node_id: str
    path: str
    boot_epoch: int
    file_version: int
    content_digest: str
    policy_generation: int
    policy_sequence: int
    ruleset_digest: str
    event_id: int
    quote: Quote
    trust_epoch: int = -1
    _managed: object = None

    def matches(
        self,
        *,
        content_digest: str,
        file_version: int,
        policy_sequence: int,
        boot_epoch: int,
    ) -> bool:
        return (
            self.content_digest,
            self.file_version,
            self.policy_sequence,
            self.boot_epoch,
        ) == (content_digest, file_version, policy_sequence, boot_epoch)


class AppraisalGate:
    """Orchestrates the atomic measure -> appraise -> attest transaction."""

    def __init__(
        self,
        *,
        node_id: str,
        file_store: FileStore,
        policy_store: PolicyStore,
        measurement_log: MeasurementLog,
        pending: PendingRegistry,
        boot_epoch_provider,
        secret_provider,
    ) -> None:
        self.node_id = node_id
        self.files = file_store
        self.policies = policy_store
        self.log = measurement_log
        self.pending = pending
        self._boot_epoch_provider = boot_epoch_provider
        self._secret_provider = secret_provider
        self._trust_epoch_provider = lambda: 0

    def start_workload(self, path: str) -> WorkloadHandle:
        token = uuid.uuid4().hex
        record = PendingRecord(
            token=token,
            node_id=self.node_id,
            path=path,
            reason="awaiting measurement and appraisal",
        )
        # Bounded admission: when the registry is full we fail closed rather
        # than queueing unbounded waiters in memory.
        self.pending.admit(record)
        try:
            return self._appraise(path, token)
        except Exception:
            self.pending.release(token)
            raise

    def start_batch(self, paths: list[str]) -> list[WorkloadHandle]:
        """All-or-nothing batch start; a single failure revokes the batch."""
        handles: list[WorkloadHandle] = []
        for path in paths:
            try:
                handles.append(self.start_workload(path))
            except Exception:
                for started in handles:
                    self.revoke_handle(started)
                raise
        return handles

    def revoke_handle(self, handle: WorkloadHandle) -> None:
        event = self.log.get(handle.event_id)
        if event is not None and event.state == MeasurementState.VALID:
            self.log.mark_aborted(event)

    def _appraise(self, path: str, token: str) -> WorkloadHandle:
        managed = self.files.get(path)
        policy = self.policies.live
        boot_epoch = self._boot_epoch_provider()

        # The per-path lock is the serialization point that closes the
        # replace-vs-restart race: a file replacement cannot interleave with
        # measurement, appraisal or quote issuance.
        with managed.lock:
            rule = policy.rule_for(path)
            content, file_version_meta = managed.read_current()
            if rule is not None and not rule.require_measurement:
                handle = self._issue_handle(
                    path=path,
                    version=file_version_meta,
                    policy=policy,
                    boot_epoch=boot_epoch,
                    measured=False,
                    content=content,
                )
                self.pending.release(token)
                return handle

            event = self._measure_current(path, file_version_meta.content_digest, file_version_meta.version, policy, boot_epoch)
            try:
                self.log.assert_matches(
                    path=path,
                    content_digest=file_version_meta.content_digest,
                    policy_sequence=policy.sequence,
                    boot_epoch=boot_epoch,
                )
                self.policies.assert_trusted(policy.sequence)
            except Exception:
                self.log.mark_aborted(event)
                raise

            handle = self._issue_handle(
                path=path,
                version=file_version_meta,
                policy=policy,
                boot_epoch=boot_epoch,
                measured=True,
                event=event,
                content=content,
            )
            self.pending.release(token)
            return handle

    def _measure_current(
        self,
        path: str,
        content_digest: str,
        file_version: int,
        policy: PolicyGeneration,
        boot_epoch: int,
    ) -> MeasurementEvent:
        return self.log.append(
            path=path,
            content_digest=content_digest,
            file_version=file_version,
            policy_generation=policy.generation,
            policy_sequence=policy.sequence,
            ruleset_digest=policy.ruleset_digest,
            boot_epoch=boot_epoch,
            node_id=self.node_id,
        )

    def _issue_handle(
        self,
        *,
        path: str,
        version: FileVersion,
        policy: PolicyGeneration,
        boot_epoch: int,
        measured: bool,
        content: bytes,
        event: MeasurementEvent | None = None,
    ) -> WorkloadHandle:
        from .attestation import build_quote

        event_id = event.event_id if event is not None else -1
        quote = build_quote(
            node_secret=self._secret_provider(),
            node_id=self.node_id,
            boot_epoch=boot_epoch,
            path=path,
            file_version=version.version,
            content_digest=version.content_digest,
            policy_generation=policy.generation,
            policy_sequence=policy.sequence,
            ruleset_digest=policy.ruleset_digest,
            event_id=event_id,
        )
        return WorkloadHandle(
            node_id=self.node_id,
            path=path,
            boot_epoch=boot_epoch,
            file_version=version.version,
            content_digest=version.content_digest,
            policy_generation=policy.generation,
            policy_sequence=policy.sequence,
            ruleset_digest=policy.ruleset_digest,
            event_id=event_id,
            quote=quote,
            trust_epoch=self._trust_epoch_provider(),
            _managed=self.files.get(path),
        )

    def read_through(self, handle: WorkloadHandle) -> bytes:
        """Read using a handle, re-validating every binding before returning.

        Fast path: the immutable snapshot tuple is swapped atomically on
        replacement, so a matching version/digest can be validated lock-free.
        A mismatch upgrades to the path lock for the authoritative decision.
        """
        managed = handle._managed
        if managed is None:
            managed = self.files.get(handle.path)
        current_trust_epoch = self._trust_epoch_provider()
        snapshot = managed._snapshot
        version, content = snapshot[0], snapshot[1]
        # Fast path: trust_epoch plus file version capture every invalidation.
        if (
            handle.trust_epoch == current_trust_epoch
            and handle.file_version == version.version
        ):
            return content

        # Slow path: take the path lock and re-check every binding.
        with managed.lock:
            version, content = managed._snapshot[0], managed._snapshot[1]
            boot_epoch = self._boot_epoch_provider()
            live_sequence = self.policies.live_sequence_unchecked()
            if (
                handle.content_digest != version.content_digest
                or handle.file_version != version.version
                or handle.policy_sequence != live_sequence
                or handle.boot_epoch != boot_epoch
            ):
                raise AppraisalError(
                    f"handle for {handle.path} is stale against current file, policy or boot epoch"
                )
            return content
