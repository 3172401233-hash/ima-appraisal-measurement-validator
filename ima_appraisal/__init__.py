"""IMA appraisal and measurement validator.

The package models a userspace Integrity Measurement Architecture style
validator with four hard guarantees:

1. Every workload start is atomically bound to the current file content,
   the live policy generation and a traceable measurement record.
2. Revoked or superseded policy generations can never make old digests
   trusted again (monotonic policy sequence, boot-epoch high-water mark).
3. A failed start leaves no partial trust state (fail-closed transactions).
4. Multi-node aggregation can never merge measurements of different files.

Every stateful collection has a real, enforced capacity.
"""

from .appraisal import AppraisalGate, PendingRecord, PendingRegistry, WorkloadHandle
from .attestation import AttestationVerifier, Quote, build_quote
from .bounds import BoundedLRU, BoundedRingBuffer
from .cluster import ClusterVerifier, MeasurementSplicingError
from .errors import (
    AppraisalError,
    AttestationError,
    CapacityError,
    IMABaseError,
    PolicyError,
    RevokedGenerationError,
    StaleMeasurementError,
)
from .files import FileStore, FileVersion, ManagedFile
from .measurement import MeasurementEvent, MeasurementLog, MeasurementState
from .node import Node, MemoryUsage
from .policy import PolicyGeneration, PolicyRule, PolicyStore

__all__ = [
    "AppraisalError",
    "AppraisalGate",
    "AttestationError",
    "AttestationVerifier",
    "BoundedLRU",
    "BoundedRingBuffer",
    "ClusterVerifier",
    "CapacityError",
    "FileStore",
    "FileVersion",
    "IMABaseError",
    "ManagedFile",
    "MeasurementEvent",
    "MeasurementLog",
    "MeasurementSplicingError",
    "MeasurementState",
    "MemoryUsage",
    "Node",
    "PendingRecord",
    "PendingRegistry",
    "PolicyError",
    "PolicyGeneration",
    "PolicyRule",
    "PolicyStore",
    "Quote",
    "RevokedGenerationError",
    "StaleMeasurementError",
    "WorkloadHandle",
]
