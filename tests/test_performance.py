import os
import time
import unittest

from ima_appraisal import Node, PolicyRule


def percentile(samples, pct):
    ordered = sorted(samples)
    index = min(len(ordered) - 1, int(round((pct / 100.0) * (len(ordered) - 1))))
    return ordered[index]


def median(samples):
    return percentile(samples, 50)


class PerformanceTests(unittest.TestCase):
    def test_recovery_under_three_seconds(self):
        node = Node(
            "n1",
            "secret",
            initial_rules=[PolicyRule(f"/f{i}") for i in range(500)],
            max_measurement_events=4096,
        )
        for index in range(500):
            node.add_file(f"/f{index}", os.urandom(2048))

        elapsed = node.crash_recover()
        self.assertLess(elapsed, 3.0, f"recovery took {elapsed:.3f}s")
        self.assertTrue(node.log.verify_chain())
        # Recovery measurements are immediately usable.
        handle = node.start_workload("/f0")
        self.assertEqual(handle.boot_epoch, node.boot_epoch)

    def test_read_throughput_and_p99_overhead(self):
        node = Node("n1", "secret", initial_rules=[PolicyRule("/data")])
        payload = os.urandom(256 * 1024)
        node.add_file("/data", payload)
        handle = node.start_workload("/data")
        managed = node.files.get("/data")
        batch = 64
        batches_per_round = 512
        rounds = 9

        # Warm up allocators and caches.
        for _ in range(1000):
            managed.read_current()
            node.read_through(handle)

        # Each round alternates baseline and gated batches back to back so the
        # same scheduler jitter is seen by both.  We collect per-round
        # throughput ratios and per-round P99 latency values, then compare the
        # median rounds. Aggregating before the relative comparison keeps a
        # single noisy micro-batch from dominating the statistic.
        throughput_ratios: list[float] = []
        baseline_p99s: list[float] = []
        gated_p99s: list[float] = []
        for _ in range(rounds):
            baseline_total = 0.0
            gated_total = 0.0
            base_latencies: list[float] = []
            gated_latencies: list[float] = []
            for _ in range(batches_per_round):
                tick = time.perf_counter()
                for _ in range(batch):
                    # Baseline: concurrency-safe file read with the path lock,
                    # but without appraisal binding validation.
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
            throughput_ratios.append(baseline_total / gated_total)
            baseline_p99s.append(percentile(base_latencies, 99))
            gated_p99s.append(percentile(gated_latencies, 99))

        throughput_ratio = median(throughput_ratios)
        baseline_p99 = median(baseline_p99s)
        gated_p99 = median(gated_p99s)
        p99_increase = (gated_p99 - baseline_p99) / baseline_p99
        self.assertEqual(node.read_through(handle), payload)

        self.assertGreaterEqual(
            throughput_ratio, 0.75,
            f"throughput ratio {throughput_ratio:.3f} below 0.75",
        )
        self.assertLessEqual(
            p99_increase, 0.15,
            f"p99 increase {p99_increase:.3f} above 0.15",
        )


if __name__ == "__main__":
    unittest.main()
