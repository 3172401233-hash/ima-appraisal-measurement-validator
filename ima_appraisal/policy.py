"""Policy generations with monotonic sequences and revocation.

A policy *generation* is the human-visible policy version; the same
generation number can reappear after a rollback.  A policy *sequence* is
the strictly monotonic, never-reused counter that distinguishes each
activation.  Trust decisions always bind to the sequence, so an old digest
can never be revived by reusing an old generation number.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field

from .bounds import BoundedLRU
from .digest import canonical_json, sha256_hex
from .errors import PolicyError, RevokedGenerationError


@dataclass(frozen=True)
class PolicyRule:
    """A single appraisal rule.

    ``path`` is the managed file path; ``require_measurement`` marks files
    that must carry a current measurement before their workload may start.
    """

    path: str
    require_measurement: bool = True
    mode: str = "measure_appraise"

    def canonical(self) -> str:
        return canonical_json(
            {
                "path": self.path,
                "require_measurement": self.require_measurement,
                "mode": self.mode,
            }
        )


@dataclass(frozen=True)
class PolicyGeneration:
    generation: int
    sequence: int
    rules: tuple[PolicyRule, ...]
    ruleset_digest: str
    revoked: bool
    supersedes_sequence: int | None
    description: str = ""

    def measured_paths(self) -> frozenset[str]:
        return frozenset(rule.path for rule in self.rules if rule.require_measurement)

    def rule_for(self, path: str) -> PolicyRule | None:
        for rule in self.rules:
            if rule.path == path:
                return rule
        return None


def ruleset_digest(rules: tuple[PolicyRule, ...] | list[PolicyRule]) -> str:
    body = canonical_json([rule.canonical() for rule in sorted(rules, key=lambda r: r.path)])
    return sha256_hex(body.encode("utf-8"))


class PolicyStore:
    """Holds bounded policy version history with a single live sequence."""

    def __init__(self, initial_rules: list[PolicyRule] | None = None, max_versions: int = 64) -> None:
        self._lock = threading.RLock()
        self._versions = BoundedLRU[ int, PolicyGeneration](capacity=max_versions)
        rules = tuple(initial_rules or [])
        bootstrap = PolicyGeneration(
            generation=0,
            sequence=0,
            rules=rules,
            ruleset_digest=ruleset_digest(rules),
            revoked=False,
            supersedes_sequence=None,
            description="bootstrap policy",
        )
        self._versions.put(bootstrap.sequence, bootstrap)
        self._live_sequence = 0

    @property
    def live(self) -> PolicyGeneration:
        with self._lock:
            return self._require(self._live_sequence)

    @property
    def live_sequence(self) -> int:
        with self._lock:
            return self._live_sequence

    def live_sequence_unchecked(self) -> int:
        """Fast read for callers already serialized by another lock."""
        return self._live_sequence


    def get(self, sequence: int) -> PolicyGeneration:
        with self._lock:
            return self._require(sequence)

    def _require(self, sequence: int) -> PolicyGeneration:
        version = self._versions.peek(sequence)
        if version is None:
            raise PolicyError(f"unknown policy sequence {sequence}")
        return version

    def activate(
        self,
        generation: int,
        rules: list[PolicyRule],
        *,
        description: str = "",
    ) -> PolicyGeneration:
        """Activate a new policy and revoke the previously live sequence.

        Every sequence that was ever live is revoked before the new one
        becomes live.  The old entry remains in bounded history for
        traceability but can never again produce trust.
        """
        with self._lock:
            rule_tuple = tuple(rules)
            previous = self._require(self._live_sequence)
            if not previous.revoked:
                self._versions.put(
                    previous.sequence,
                    PolicyGeneration(
                        generation=previous.generation,
                        sequence=previous.sequence,
                        rules=previous.rules,
                        ruleset_digest=previous.ruleset_digest,
                        revoked=True,
                        supersedes_sequence=previous.supersedes_sequence,
                        description=previous.description,
                    ),
                )
            next_sequence = self._max_sequence_locked() + 1
            activated = PolicyGeneration(
                generation=generation,
                sequence=next_sequence,
                rules=rule_tuple,
                ruleset_digest=ruleset_digest(rule_tuple),
                revoked=False,
                supersedes_sequence=previous.sequence,
                description=description,
            )
            self._versions.put(next_sequence, activated)
            self._live_sequence = next_sequence
            return activated

    def rollback(self, target_generation: int, rules: list[PolicyRule], *, description: str = "") -> PolicyGeneration:
        """Reactivate a previous generation under a brand-new sequence.

        The rollback receives a fresh monotonic sequence; the historical
        entry keeps its revoked state.  An attestation quoting the original
        sequence therefore stays invalid.
        """
        if target_generation < 0:
            raise PolicyError("rollback target generation must be non-negative")
        return self.activate(target_generation, rules, description=description or f"rollback to gen {target_generation}")

    def revoke(self, sequence: int) -> None:
        with self._lock:
            version = self._require(sequence)
            if version.revoked:
                return
            self._versions.put(
                sequence,
                PolicyGeneration(
                    generation=version.generation,
                    sequence=version.sequence,
                    rules=version.rules,
                    ruleset_digest=version.ruleset_digest,
                    revoked=True,
                    supersedes_sequence=version.supersedes_sequence,
                    description=version.description,
                ),
            )

    def assert_trusted(self, sequence: int) -> PolicyGeneration:
        """Raise unless ``sequence`` exists, is live and is not revoked."""
        with self._lock:
            version = self._require(sequence)
            if version.revoked:
                raise RevokedGenerationError(
                    f"policy sequence {sequence} (gen {version.generation}) is revoked"
                )
            if sequence != self._live_sequence:
                raise RevokedGenerationError(
                    f"policy sequence {sequence} is not the live sequence {self._live_sequence}"
                )
            return version

    def _max_sequence_locked(self) -> int:
        return max(self._versions.keys())

    def history(self) -> list[PolicyGeneration]:
        with self._lock:
            return [self._versions.peek(key) for key in sorted(self._versions.keys())]

    @property
    def capacity(self) -> int:
        return self._versions.capacity

    def __len__(self) -> int:
        return len(self._versions)
