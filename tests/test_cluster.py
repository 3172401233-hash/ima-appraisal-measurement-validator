import unittest

from ima_appraisal import ClusterVerifier, MeasurementSplicingError, Node, PolicyRule


class ClusterTests(unittest.TestCase):
    def _cluster_with_identical_files(self):
        rules = [PolicyRule("/app/bin")]
        nodes = []
        for index in range(3):
            node = Node(f"node-{index}", f"secret-{index}", initial_rules=rules)
            node.add_file("/app/bin", b"shared-content")
            nodes.append(node)

        cluster = ClusterVerifier()
        for index, node in enumerate(nodes):
            cluster.register_node(node.node_id, f"secret-{index}")
            cluster.observe_epoch(node.node_id, node.boot_epoch)
        return cluster, nodes

    def test_identical_measurements_aggregate(self):
        cluster, nodes = self._cluster_with_identical_files()
        quotes = [node.start_workload("/app/bin").quote for node in nodes]
        aggregate = cluster.aggregate(quotes)

        self.assertEqual(aggregate.node_count, 3)
        self.assertEqual(aggregate.path, "/app/bin")
        self.assertEqual(aggregate.content_digest, nodes[0].files.current_digest("/app/bin").content_digest)
        self.assertEqual(len(aggregate.aggregate_digest), 64)

    def test_different_file_digests_cannot_be_spliced(self):
        cluster, nodes = self._cluster_with_identical_files()
        nodes[1].replace_file("/app/bin", b"different-content")
        quotes = [
            nodes[0].start_workload("/app/bin").quote,
            nodes[1].start_workload("/app/bin").quote,
            nodes[2].start_workload("/app/bin").quote,
        ]
        with self.assertRaises(MeasurementSplicingError):
            cluster.aggregate(quotes)

    def test_different_policy_sequences_cannot_be_merged(self):
        cluster, nodes = self._cluster_with_identical_files()
        nodes[2].update_policy(1, [PolicyRule("/app/bin")])
        quotes = [
            nodes[0].start_workload("/app/bin").quote,
            nodes[1].start_workload("/app/bin").quote,
            nodes[2].start_workload("/app/bin").quote,
        ]
        with self.assertRaises(MeasurementSplicingError):
            cluster.aggregate(quotes)

    def test_duplicate_node_and_path_mix_rejected(self):
        cluster, nodes = self._cluster_with_identical_files()
        quote = nodes[0].start_workload("/app/bin").quote
        with self.assertRaises(MeasurementSplicingError):
            cluster.aggregate([quote, quote])

        nodes[0].add_file("/app/other", b"x")
        other = nodes[0].start_workload("/app/other").quote
        with self.assertRaises(MeasurementSplicingError):
            cluster.aggregate([quote, other])


if __name__ == "__main__":
    unittest.main()
