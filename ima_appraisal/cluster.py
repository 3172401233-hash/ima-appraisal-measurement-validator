"""Multi-node measurement aggregation with strict anti-splicing rules."""

from __future__ import annotations

from dataclasses import dataclass

from .attestation import AttestationVerifier, Quote
from .digest import canonical_json, sha256_hex
from .errors import AttestationError


class MeasurementSplicingError(AttestationError):
    """Quotes for the same logical path described different file contents."""


@dataclass(frozen=True)
class AggregateMeasurement:
    path: str
    content_digest: str
    policy_sequence: int
    policy_generation: int
    ruleset_digest: str
    node_count: int
    node_ids: tuple[str, ...]
    aggregate_digest: str


class ClusterVerifier:
    """Verifies and aggregates quotes from independent nodes.

    Aggregation is allowed only when every quote for a path attests to the
    identical content digest, file version and policy sequence.  A digest
    mismatch means different files would be stitched into one measurement and
    is therefore rejected rather than merged.
    """

    def __init__(self) -> None:
        self.verifier = AttestationVerifier()

    def register_node(self, node_id: str, secret: str) -> None:
        self.verifier.register_node(node_id, secret)

    def observe_epoch(self, node_id: str, boot_epoch: int) -> None:
        self.verifier.observe_epoch(node_id, boot_epoch)

    def aggregate(self, quotes: list[Quote]) -> AggregateMeasurement:
        if not quotes:
            raise MeasurementSplicingError("cannot aggregate an empty quote set")

        paths = {quote.path for quote in quotes}
        if len(paths) != 1:
            raise MeasurementSplicingError(
                f"aggregate spans multiple paths {sorted(paths)}; one measurement per file only"
            )

        seen_nodes: set[str] = set()
        for quote in quotes:
            if quote.node_id in seen_nodes:
                raise MeasurementSplicingError(
                    f"duplicate node {quote.node_id} in aggregation set"
                )
            seen_nodes.add(quote.node_id)

        for quote in quotes:
            self.verifier.verify(quote)

        reference = quotes[0]
        for quote in quotes:
            if quote.content_digest != reference.content_digest:
                raise MeasurementSplicingError(
                    f"node {quote.node_id} digest {quote.content_digest[:12]} differs from "
                    f"reference {reference.content_digest[:12]} for {quote.path}"
                )
            if quote.file_version != reference.file_version:
                raise MeasurementSplicingError(
                    f"node {quote.node_id} file version {quote.file_version} != {reference.file_version}"
                )
            if quote.policy_sequence != reference.policy_sequence:
                raise MeasurementSplicingError(
                    f"node {quote.node_id} policy sequence {quote.policy_sequence} != "
                    f"{reference.policy_sequence}"
                )
            if quote.ruleset_digest != reference.ruleset_digest:
                raise MeasurementSplicingError(
                    f"node {quote.node_id} ruleset differs from reference ruleset"
                )

        ordered = sorted(quotes, key=lambda q: q.node_id)
        aggregate_digest = sha256_hex(
            canonical_json(
                [
                    {
                        "node_id": q.node_id,
                        "boot_epoch": q.boot_epoch,
                        "event_id": q.event_id,
                        "signature": q.signature,
                    }
                    for q in ordered
                ]
            ).encode("utf-8")
        )
        return AggregateMeasurement(
            path=reference.path,
            content_digest=reference.content_digest,
            policy_sequence=reference.policy_sequence,
            policy_generation=reference.policy_generation,
            ruleset_digest=reference.ruleset_digest,
            node_count=len(quotes),
            node_ids=tuple(sorted(seen_nodes)),
            aggregate_digest=aggregate_digest,
        )
