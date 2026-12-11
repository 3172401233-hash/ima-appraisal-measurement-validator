import unittest

from ima_appraisal import BoundedLRU, BoundedRingBuffer, CapacityError, Node, PolicyRule


class BoundEnforcementTests(unittest.TestCase):
    def test_ring_never_exceeds_capacity(self):
        ring = BoundedRingBuffer(capacity=5)
        for item in range(1000):
            ring.append(item)
        self.assertEqual(len(ring), 5)
        self.assertEqual(ring.snapshot(), [995, 996, 997, 998, 999])

    def test_lru_eviction_and_admission(self):
        lru = BoundedLRU(capacity=3)
        for key in range(5):
            lru.put(key, key * 10)
        self.assertEqual(len(lru), 3)
        self.assertEqual(sorted(lru.keys()), [2, 3, 4])

        # admit never evicts; at capacity it rejects instead.
        with self.assertRaises(CapacityError):
            lru.admit(5, 50)

    def test_node_memory_usage_always_within_bounds(self):
        node = Node(
            "n1",
            "secret",
            initial_rules=[PolicyRule("/f0")],
            max_files=8,
            max_measurement_events=16,
            max_policy_versions=4,
            max_pending=8,
        )
        for index in range(40):
            path = f"/f{index % 16}"
            if not node.files.contains(path):
                node.add_file(path, f"content-{index}".encode())
            else:
                node.replace_file(path, f"content-{index}".encode())
            node.start_workload(path)
            if index % 3 == 0:
                node.update_policy(index, [PolicyRule(path)])

        usage = node.memory_usage()
        self.assertTrue(usage.within_bounds(), usage)
        self.assertLessEqual(usage.measurement_events, 16)
        self.assertLessEqual(usage.file_digest_records, 8)
        self.assertLessEqual(usage.policy_versions, 4)
        self.assertEqual(usage.pending_verifications, 0)
        self.assertTrue(node.log.verify_chain())


if __name__ == "__main__":
    unittest.main()
