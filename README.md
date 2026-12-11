# ima-appraisal-measurement-validator

Starting snapshot for the IMA appraisal and measurement task.

## Overview

A standard-library-only validator that binds each workload start to the
current file content, the live policy generation and a traceable
measurement record. It rejects replaced files using old attestations,
keeps revoked/rolled-back policy sequences dead, fails closed without
partial trust state, and refuses to splice multi-node measurements of
different files. Every stateful collection has an enforced memory bound.

See [DESIGN.md](DESIGN.md) for the full architecture and guarantee mapping.

## Quick start

```python
from ima_appraisal import Node, PolicyRule

node = Node("node-1", "node-secret", initial_rules=[PolicyRule("/app/bin")])
node.add_file("/app/bin", b"version-1")

handle = node.start_workload("/app/bin")
assert node.read_through(handle) == b"version-1"

# Replacing the file invalidates the old handle and measurement immediately.
node.replace_file("/app/bin", b"version-2")
# node.read_through(handle)  # raises AppraisalError
fresh = node.start_workload("/app/bin")

# Policy rollback gets a fresh monotonic sequence; old quotes stay invalid.
node.rollback_policy(0, [PolicyRule("/app/bin")])
```

## Test and benchmark

```bash
python3 -m unittest discover -s tests -v
python3 benchmark.py
```

The suite covers policy revocation and rollback, file/policy race
conditions, failed-start cleanup, boot-epoch and replay rejection,
multi-node splicing prevention, enforced memory bounds, recovery time,
read throughput and P99 overhead.
