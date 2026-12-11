"""Integrity quotes and their verification.

A quote binds a measurement event to the exact file digest, file version,
policy sequence and boot epoch.  Verification is fail-closed and tracks a
per-node boot-epoch high-water mark, so a quote issued by an old boot
generation can never be accepted again once a newer epoch has been seen.
"""

from __future__ import annotations
import threading
from dataclasses import dataclass

from .digest import canonical_json, verify_signature
from .errors import AttestationError


@dataclass(frozen=True)
class Quote:
    node_id: str
    boot_epoch: int
    path: str
    file_version: int
    content_digest: str
    policy_generation: int
    policy_sequence: int
    ruleset_digest: str
    event_id: int
    signature: str

    def signed_payload(self) -> str:
        return canonical_json(
            {
                "node_id": self.node_id,
                "boot_epoch": self.boot_epoch,
                "path": self.path,
                "file_version": self.file_version,
                "content_digest": self.content_digest,
                "policy_generation": self.policy_generation,
                "policy_sequence": self.policy_sequence,
                "ruleset_digest": self.ruleset_digest,
                "event_id": self.event_id,
            }
        )


def build_quote(
    *,
    node_secret: str,
    node_id: str,
    boot_epoch: int,
    path: str,
    file_version: int,
    content_digest: str,
    policy_generation: int,
    policy_sequence: int,
    ruleset_digest: str,
    event_id: int,
) -> Quote:
    from .digest import sign

    payload = canonical_json(
        {
            "node_id": node_id,
            "boot_epoch": boot_epoch,
            "path": path,
            "file_version": file_version,
            "content_digest": content_digest,
            "policy_generation": policy_generation,
            "policy_sequence": policy_sequence,
            "ruleset_digest": ruleset_digest,
            "event_id": event_id,
        }
    )
    return Quote(
        node_id=node_id,
        boot_epoch=boot_epoch,
        path=path,
        file_version=file_version,
        content_digest=content_digest,
        policy_generation=policy_generation,
        policy_sequence=policy_sequence,
        ruleset_digest=ruleset_digest,
        event_id=event_id,
        signature=sign(node_secret, payload),
    )


class AttestationVerifier:
    """Validates quotes and rejects replays from older boot generations."""

    def __init__(self) -> None:
        self._secrets: dict[str, str] = {}
        self._high_water: dict[str, int] = {}
        self._seen_quotes: set[tuple[str, int, int]] = set()
        self._lock = threading.RLock()

    def register_node(self, node_id: str, secret: str) -> None:
        with self._lock:
            self._secrets[node_id] = secret
            self._high_water.setdefault(node_id, 0)

    def observe_epoch(self, node_id: str, boot_epoch: int) -> None:
        with self._lock:
            previous = self._high_water.get(node_id, 0)
            if boot_epoch > previous:
                self._high_water[node_id] = boot_epoch
                # Every quote from an earlier epoch is now permanently stale.
                self._seen_quotes = {
                    item for item in self._seen_quotes if not (item[0] == node_id and item[1] < boot_epoch)
                }

    def high_water(self, node_id: str) -> int:
        with self._lock:
            return self._high_water.get(node_id, 0)

    def verify(self, quote: Quote) -> None:
        with self._lock:
            secret = self._secrets.get(quote.node_id)
            if secret is None:
                raise AttestationError(f"unknown node {quote.node_id}")
            if not verify_signature(secret, quote.signed_payload(), quote.signature):
                raise AttestationError("quote signature is invalid")
            high_water = self._high_water.get(quote.node_id, 0)
            if quote.boot_epoch < high_water:
                raise AttestationError(
                    f"quote boot epoch {quote.boot_epoch} is older than observed {high_water}"
                )
            key = (quote.node_id, quote.boot_epoch, quote.event_id)
            if key in self._seen_quotes:
                raise AttestationError("quote replay detected")
            self._seen_quotes.add(key)

    def verify_binding(
        self,
        quote: Quote,
        *,
        content_digest: str,
        file_version: int,
        policy_sequence: int,
        ruleset_digest: str,
    ) -> None:
        """Verify that a quote matches the caller's current exact state."""
        self.verify(quote)
        if quote.content_digest != content_digest:
            raise AttestationError("quote digest does not match current file")
        if quote.file_version != file_version:
            raise AttestationError("quote file version does not match current file")
        if quote.policy_sequence != policy_sequence:
            raise AttestationError("quote policy sequence does not match live policy")
        if quote.ruleset_digest != ruleset_digest:
            raise AttestationError("quote ruleset digest does not match live policy")
