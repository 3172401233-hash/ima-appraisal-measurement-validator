# IMA Appraisal and Measurement Validator

A userspace model of an Integrity Measurement Architecture style validator
that binds every workload start to the exact current file content, the live
policy generation and a tamper-evident measurement record.

## Threat model and guarantees

### 1. Atomic binding of file, policy and measurement

`AppraisalGate.start_workload` runs the full measure -> appraise -> attest
transaction while holding the per-path file lock
(`ima_appraisal/appraisal.py`). A concurrent file replacement cannot
interleave: `ManagedFile.replace` takes the same lock and atomically swaps
an immutable `(FileVersion, content)` snapshot. The issued `WorkloadHandle`
records the content digest, file version, policy generation/sequence,
ruleset digest, boot epoch, measurement event id and a signed quote.

### 2. Replaced files cannot reuse old attestations

`Node.replace_file` installs a new file version, invalidates the path's
latest-measurement pointer and bumps the monotonic `trust_epoch`. An old
handle fails `read_through` because its `trust_epoch` and file version no
longer match; an old measurement fails `MeasurementLog.assert_matches` on
the digest, and an old quote fails the binding check in
`AttestationVerifier.verify_binding`.

### 3. Revocation and rollback cannot revive old digests

Policy versions separate the human-visible *generation* from a strictly
monotonic, never-reused *sequence* (`ima_appraisal/policy.py`). Activating
a policy revokes the previously live sequence; a rollback reuses the old
generation number but allocates a brand-new sequence. The original
sequence stays revoked forever, so an attestation quoting it can never
produce trust again. `PolicyStore.assert_trusted` rejects any sequence
that is revoked or not live.

### 4. Failed starts leave no partial trust

Pending starts are tracked in a bounded `PendingRegistry`. The admission
call fails closed with `CapacityError` when the registry is full, and every
exit path (success or exception) releases the pending token. A failed
appraisal marks its measurement event `ABORTED`; aborted events never occupy
the per-path latest-measurement slot. `start_batch` is all-or-nothing and
revokes already-issued handles if any member fails.

### 5. Multi-node measurements cannot be stitched

`ClusterVerifier.aggregate` accepts a quote set only when every node
attests to the same path, identical content digest, identical file version,
identical policy sequence and identical ruleset digest. A digest or version
mismatch raises `MeasurementSplicingError` instead of merging distinct
files. Duplicate nodes and mixed-path quote sets are rejected before
signature verification.

### 6. Old boot generations are rejected

Each quote carries the node's boot epoch. `AttestationVerifier` tracks a
per-node high-water mark: once a newer epoch is observed, every quote from
an older epoch is rejected, and replayed quote signatures are detected via
the per-epoch event-id set.

## Tamper-evident measurement log

`MeasurementLog` is a PCR-style hash chain. Each event's anchor is
`sha256(prev_anchor || canonical_event)` (`ima_appraisal/measurement.py`).
The in-memory ring is bounded; when an event is evicted its anchor is
folded into a permanent accumulator, so `verify_chain` can still validate
every retained link while memory stays capped. A separate bounded index
tracks only the latest non-aborted event per path.

## Real memory bounds

Every growing collection is a `BoundedRingBuffer` or `BoundedLRU`
(`ima_appraisal/bounds.py`) with a hard capacity:

| State | Container | Default cap |
| --- | --- | --- |
| Measurement events | hash-chained ring + per-path index | 4096 / 2048 |
| File digest/version records | file registry + per-file history | 4096 / 16 |
| Policy versions | bounded LRU | 64 |
| Pending verifications | fail-closed LRU | 1024 |

`Node.memory_usage()` reports live counts against each capacity and
`MemoryUsage.within_bounds()` asserts the invariants. Eviction is used for
append-only history; pending records use strict admission so overload
produces a clean failure rather than unbounded growth.

## Performance design

The gated read fast path in `Node.read_through` is lock-free in the steady
state: the file snapshot tuple is immutable and swapped atomically, and a
single monotonic `trust_epoch` plus the file version captures every
invalidation (replacement, policy update, rollback, reboot). A mismatch
upgrades to the path lock for the authoritative decision. Crash recovery
re-measures every covered file under the live policy and new boot epoch,
then verifies the hash chain.

Measured budgets (see `benchmark.py` and `tests/test_performance.py`):

- recovery under 3 seconds (typically ~10 ms for 500 files),
- gated read throughput at or above 75% of the locked-read baseline,
- P99 relative read overhead at or below 15%,
- all four memory categories stay within their configured caps,
- workloads outside the changed policy/file path start unaffected.

## Layout

- `ima_appraisal/bounds.py` - bounded ring and LRU primitives.
- `ima_appraisal/policy.py` - generations, monotonic sequences, revocation.
- `ima_appraisal/files.py` - versioned, locked, snapshot-based file store.
- `ima_appraisal/measurement.py` - hash-chained bounded measurement log.
- `ima_appraisal/attestation.py` - signed quotes and epoch/replay checks.
- `ima_appraisal/appraisal.py` - fail-closed start transactions and handles.
- `ima_appraisal/node.py` - node orchestration, reboot and crash recovery.
- `ima_appraisal/cluster.py` - anti-splicing multi-node aggregation.
- `tests/` - 33 unittest cases covering every guarantee and budget.
- `benchmark.py` - standalone performance and bounds benchmark.
