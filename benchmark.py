"""Reproducible performance benchmark for the measurement validator.

Run with::

    python3 benchmark.py

It reports:
  * crash-recovery time against the 3 second budget,
  * gated read throughput as a ratio of the locked-read baseline (>= 0.75),
  * P99 relative read overhead (<= 0.15),
  * measured memory usage against the configured hard bounds.
"""

from __future__ import annotations

import os
import time

from ima_appraisal import Node, PolicyRule


def percentile(samples, pct):
    ordered = sorted(samples)
    index = min(len(ordered) - 1, int(round((pct / 100.0) * (len(ordered) - 1))))
    return ordered[index]


def median(samples):
    return percentile(samples, 50)


def benchmark_recovery():
    node = Node(
        "bench-node",
        "secret",
        initial_rules=[PolicyRule(f"/f{i}") for i in range(500)],
        max_measurement_events=4096,
    )
    for index in range(500):
        node.add_file(f"/f{index}", os.urandom(2048))
    elapsed = node.crash_recover()
    print(f"recovery: {elapsed * 1000:.2f} ms (budget 3000 ms)")
    assert elapsed < 3.0


def benchmark_reads():
    node = Node("bench-node", "secret", initial_rules=[PolicyRule("/data")])
    node.add_file("/data", os.urandom(256 * 1024))
    handle = node.start_workload("/data")
    managed = node.files.get("/data")

    for _ in range(1000):
        managed.read_current()
        node.read_through(handle)

    batch = 64
    batches_per_round = 512
    rounds = 9
    ratios = []
    baseline_p99s = []
    gated_p99s = []
    for _ in range(rounds):
        baseline_total = 0.0
        gated_total = 0.0
        base_latencies = []
        gated_latencies = []
        for _ in range(batches_per_round):
            tick = time.perf_counter()
            for _ in range(batch):
                managed.read_current()
            base_batch = time.perf_counter() - tick

            tick = time.perf_counter()
            for _ in range(batch):
                node.read_through(handle)
            gated_batch = time.perf_counter() - tick

            baseline_total += base_batch
            gated_total += gated_batch
            base_latencies.append(base_batch)
            gated_latencies.append(gated_batch)
        ratios.append(baseline_total / gated_total)
        baseline_p99s.append(percentile(base_latencies, 99))
        gated_p99s.append(percentile(gated_latencies, 99))

    throughput_ratio = median(ratios)
    baseline_p99 = median(baseline_p99s)
    gated_p99 = median(gated_p99s)
    p99_increase = (gated_p99 - baseline_p99) / baseline_p99
    print(f"throughput ratio: {throughput_ratio:.3f} (minimum 0.75)")
    print(f"p99 relative overhead: {p99_increase * 100:.2f}% (maximum 15%)")
    assert throughput_ratio >= 0.75
    assert p99_increase <= 0.15


def benchmark_bounds():
    node = Node(
        "bench-node",
        "secret",
        initial_rules=[PolicyRule("/f0")],
        max_files=8,
        max_measurement_events=16,
        max_policy_versions=4,
        max_pending=8,
    )
    for index in range(80):
        path = f"/f{index % 16}"
        if not node.files.contains(path):
            node.add_file(path, f"content-{index}".encode())
        else:
            node.replace_file(path, f"content-{index}".encode())
        node.start_workload(path)
        if index % 4 == 0:
            node.update_policy(index, [PolicyRule(path)])

    usage = node.memory_usage()
    print("memory usage (all bounded):")
    print(f"  measurement events : {usage.measurement_events}/{usage.measurement_capacity}")
    print(f"  file digest records: {usage.file_digest_records}/{usage.file_digest_capacity}")
    print(f"  policy versions    : {usage.policy_versions}/{usage.policy_capacity}")
    print(f"  pending checks     : {usage.pending_verifications}/{usage.pending_capacity}")
    assert usage.within_bounds()


if __name__ == "__main__":
    benchmark_recovery()
    benchmark_reads()
    benchmark_bounds()
    print("all benchmark budgets satisfied")
