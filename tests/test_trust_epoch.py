import unittest

from ima_appraisal import AppraisalError, Node, PolicyRule


class TrustEpochTests(unittest.TestCase):
    def _node(self):
        node = Node("n1", "secret", initial_rules=[PolicyRule("/app/bin")])
        node.add_file("/app/bin", b"v1")
        return node

    def test_every_invalidation_rejects_old_handle(self):
        node = self._node()
        handle = node.start_workload("/app/bin")
        self.assertEqual(node.read_through(handle), b"v1")

        node.replace_file("/app/bin", b"v2")
        with self.assertRaises(AppraisalError):
            node.read_through(handle)

        handle = node.start_workload("/app/bin")
        node.update_policy(1, [PolicyRule("/app/bin")])
        with self.assertRaises(AppraisalError):
            node.read_through(handle)

        handle = node.start_workload("/app/bin")
        node.rollback_policy(0, [PolicyRule("/app/bin")])
        with self.assertRaises(AppraisalError):
            node.read_through(handle)

        # Revoking a historical sequence never revives it; the live handle is
        # unaffected because it references the current sequence.
        handle = node.start_workload("/app/bin")
        node.revoke_policy_sequence(0)
        self.assertEqual(node.read_through(handle), b"v2")

        handle = node.start_workload("/app/bin")
        node.reboot()
        with self.assertRaises(AppraisalError):
            node.read_through(handle)

    def test_recovered_handles_require_remeasurement(self):
        node = self._node()
        old_handle = node.start_workload("/app/bin")
        node.crash_recover()
        with self.assertRaises(AppraisalError):
            node.read_through(old_handle)
        new_handle = node.start_workload("/app/bin")
        self.assertEqual(node.read_through(new_handle), b"v1")

    def test_concurrent_invalidation_never_returns_wrong_content(self):
        import threading

        node = self._node()
        errors = []
        stop = threading.Event()

        def invalidator():
            counter = 0
            while not stop.is_set():
                counter += 1
                node.replace_file("/app/bin", f"v{counter}".encode())

        def reader():
            try:
                for _ in range(300):
                    handle = node.start_workload("/app/bin")
                    data = node.read_through(handle)
                    current = node.files.current_digest("/app/bin")
                    from ima_appraisal.digest import content_digest

                    self.assertEqual(content_digest(data), current.content_digest)
            except AppraisalError:
                # A handle invalidated mid-flight is expected to fail closed.
                pass
            except Exception as exc:  # pragma: no cover
                errors.append(exc)

        threads = [threading.Thread(target=invalidator), threading.Thread(target=reader)]
        for thread in threads:
            thread.start()
        stop.set()
        for thread in threads:
            thread.join(timeout=10)
        self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
