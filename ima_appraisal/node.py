"""Single-node orchestration tying together the whole validator stack."""

from __future__ import annotations

import time
from dataclasses import dataclass

from .appraisal import AppraisalGate, PendingRegistry, WorkloadHandle
from .attestation import AttestationVerifier, Quote
from .errors import AppraisalError, IMABaseError
from .files import FileStore, FileVersion
from .measurement import MeasurementLog
from .policy import PolicyGeneration, PolicyRule, PolicyStore


@dataclass(frozen=True)
class MemoryUsage:
    measurement_events: int
    measurement_capacity: int
    file_digest_records: int
    file_digest_capacity: int
    policy_versions: int
    policy_capacity: int
    pending_verifications: int
    pending_capacity: int

    def within_bounds(self) -> bool:
        return (
            self.measurement_events <= self.measurement_capacity
            and self.file_digest_records <= self.file_digest_capacity
            and self.policy_versions <= self.policy_capacity
            and self.pending_verifications <= self.pending_capacity
        )


class Node:
    def __init__(
        self,
        node_id: str,
        secret: str,
        *,
        initial_rules: list[PolicyRule] | None = None,
        max_files: int = 4096,
        max_measurement_events: int = 4096,
        max_policy_versions: int = 64,
        max_pending: int = 1024,
    ) -> None:
        self.node_id = node_id
        self._secret = secret
        self.boot_epoch = 1
        self.trust_epoch = 0

        self.files = FileStore(max_files=max_files)
        self.policies = PolicyStore(initial_rules=initial_rules, max_versions=max_policy_versions)
        self.log = MeasurementLog(capacity=max_measurement_events)
        self.pending = PendingRegistry(capacity=max_pending)
        self.verifier = AttestationVerifier()
        self.verifier.register_node(node_id, secret)
        self.verifier.observe_epoch(node_id, self.boot_epoch)

        self.gate = AppraisalGate(
            node_id=node_id,
            file_store=self.files,
            policy_store=self.policies,
            measurement_log=self.log,
            pending=self.pending,
            boot_epoch_provider=self._epoch_slot,
            secret_provider=lambda: self._secret,
        )
        self.gate._trust_epoch_provider = self._trust_epoch_slot

    def _bump_trust_epoch(self) -> None:
        self.trust_epoch += 1

    def _trust_epoch_slot(self) -> int:
        return self.trust_epoch

    def _epoch_slot(self) -> int:
        return self.boot_epoch

    # ----- file lifecycle -------------------------------------------------

    def add_file(self, path: str, content: bytes) -> FileVersion:
        return self.files.create(path, content)

    def replace_file(self, path: str, content: bytes) -> FileVersion:
        """Replace file content.

        Any previous measurement becomes stale: the path's latest pointer is
        invalidated so an old digest/quote can never authorize the new file.
        """
        version = self.files.replace(path, content)
        self.log.invalidate_path(path)
        self._bump_trust_epoch()
        return version

    def read_file(self, path: str) -> bytes:
        content, _version = self.files.read(path)
        return content

    # ----- policy lifecycle ----------------------------------------------

    def update_policy(
        self,
        generation: int,
        rules: list[PolicyRule],
        *,
        description: str = "",
    ) -> PolicyGeneration:
        activated = self.policies.activate(generation, rules, description=description)
        self._bump_trust_epoch()
        # Old measurements reference the previous sequence and now fail the
        # exact-sequence check; clear their latest pointers as well.
        for path in activated.measured_paths():
            self.log.invalidate_path(path)
        return activated

    def rollback_policy(self, generation: int, rules: list[PolicyRule]) -> PolicyGeneration:
        activated = self.policies.rollback(generation, rules)
        self._bump_trust_epoch()
        for path in activated.measured_paths():
            self.log.invalidate_path(path)
        return activated

    def revoke_policy_sequence(self, sequence: int) -> None:
        self.policies.revoke(sequence)

    @property
    def live_policy(self) -> PolicyGeneration:
        return self.policies.live

    # ----- workload lifecycle --------------------------------------------

    def start_workload(self, path: str) -> WorkloadHandle:
        return self.gate.start_workload(path)

    def start_batch(self, paths: list[str]) -> list[WorkloadHandle]:
        return self.gate.start_batch(paths)

    def read_through(self, handle: WorkloadHandle) -> bytes:
        managed = handle._managed
        if managed is None:
            managed = self.files.get(handle.path)
        snapshot = managed._snapshot
        version = snapshot[0]
        # Fast path: a single trust-epoch integer plus the file version
        # captures every invalidation (replacement, policy change, reboot).
        if handle.trust_epoch == self.trust_epoch and handle.file_version == version.version:
            return snapshot[1]
        # Any epoch mismatch requires the authoritative locked decision.
        return self.gate.read_through(handle)

    # ----- attestation ----------------------------------------------------

    def issue_quote(self, handle: WorkloadHandle) -> Quote:
        return handle.quote

    def accept_remote_quote(self, quote: Quote) -> None:
        """Verify a remote quote against this node's observed epochs.

        The verifier's boot-epoch high-water mark rejects old-boot quotes.
        """
        self.verifier.verify(quote)

    def observe_remote_epoch(self, node_id: str, boot_epoch: int, secret: str | None = None) -> None:
        if secret is not None:
            self.verifier.register_node(node_id, secret)
        self.verifier.observe_epoch(node_id, boot_epoch)

    # ----- reboot and recovery -------------------------------------------

    def reboot(self) -> None:
        self.boot_epoch += 1
        self._bump_trust_epoch()
        self.verifier.observe_epoch(self.node_id, self.boot_epoch)
        # A new boot invalidates every previous latest pointer; workloads must
        # be re-measured against the current content and live policy.
        for path in self.files.paths():
            self.log.invalidate_path(path)

    def crash_recover(self) -> float:
        """Rebuild trusted state after a crash and return elapsed seconds."""
        started = time.perf_counter()
        self.boot_epoch += 1
        self._bump_trust_epoch()
        self.verifier.observe_epoch(self.node_id, self.boot_epoch)
        live = self.policies.live
        for path in self.files.paths():
            self.log.invalidate_path(path)
            rule = live.rule_for(path)
            if rule is None or not rule.require_measurement:
                continue
            _content, version = self.files.read(path)
            self.log.append(
                path=path,
                content_digest=version.content_digest,
                file_version=version.version,
                policy_generation=live.generation,
                policy_sequence=live.sequence,
                ruleset_digest=live.ruleset_digest,
                boot_epoch=self.boot_epoch,
                node_id=self.node_id,
            )
        elapsed = time.perf_counter() - started
        if not self.log.verify_chain():
            raise IMABaseError("measurement log failed integrity check after recovery")
        return elapsed

    # ----- introspection --------------------------------------------------

    def memory_usage(self) -> MemoryUsage:
        return MemoryUsage(
            measurement_events=len(self.log),
            measurement_capacity=self.log.capacity,
            file_digest_records=len(self.files),
            file_digest_capacity=self.files.capacity,
            policy_versions=len(self.policies),
            policy_capacity=self.policies.capacity,
            pending_verifications=self.pending.count(),
            pending_capacity=self.pending.capacity,
        )
