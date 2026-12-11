import threading
import unittest

from ima_appraisal import (
    AppraisalError,
    CapacityError,
    Node,
    PolicyRule,
    StaleMeasurementError,
)


def make_node(**kwargs):
    rules = kwargs.pop("rules", [PolicyRule("/app/bin"), PolicyRule("/app/lib")])
    return Node("n1", "secret", initial_rules=rules, **kwargs)


class AppraisalScenarioTests(unittest.TestCase):
    def test_every_start_binds_current_file_policy_and_measurement(self):
        node = make_node()
        node.add_file("/app/bin", b"version-1")
        handle = node.start_workload("/app/bin")
        current = node.files.current_digest("/app/bin")
        live = node.live_policy

        self.assertEqual(handle.content_digest, current.content_digest)
        self.assertEqual(handle.file_version, current.version)
        self.assertEqual(handle.policy_sequence, live.sequence)
        event = node.log.latest_for("/app/bin")
        self.assertEqual(event.event_id, handle.event_id)
        self.assertEqual(event.content_digest, current.content_digest)

    def test_replaced_file_cannot_use_old_attestation(self):
        node = make_node()
        node.add_file("/app/bin", b"version-1")
        old_handle = node.start_workload("/app/bin")

        node.replace_file("/app/bin", b"version-2")
        # The old measurement pointer is invalidated immediately.
        self.assertIsNone(node.log.latest_for("/app/bin"))
        with self.assertRaises(AppraisalError):
            node.read_through(old_handle)
        with self.assertRaises(StaleMeasurementError):
            node.log.assert_matches(
                path="/app/bin",
                content_digest=node.files.current_digest("/app/bin").content_digest,
                policy_sequence=node.live_policy.sequence,
                boot_epoch=node.boot_epoch,
            )

        # A fresh start re-measures and only the new digest is trusted.
        new_handle = node.start_workload("/app/bin")
        self.assertEqual(new_handle.content_digest, node.files.current_digest("/app/bin").content_digest)
        self.assertNotEqual(new_handle.quote.signature, old_handle.quote.signature)

    def test_policy_update_invalidates_old_measurement(self):
        node = make_node()
        node.add_file("/app/bin", b"version-1")
        handle = node.start_workload("/app/bin")

        node.update_policy(1, [PolicyRule("/app/bin"), PolicyRule("/app/lib")])
        with self.assertRaises(AppraisalError):
            node.read_through(handle)

        new_handle = node.start_workload("/app/bin")
        self.assertEqual(new_handle.policy_sequence, node.live_policy.sequence)
        self.assertEqual(new_handle.policy_generation, 1)

    def test_rollback_revives_generation_but_not_old_digest_trust(self):
        node = make_node()
        node.add_file("/app/bin", b"version-1")
        gen0_handle = node.start_workload("/app/bin")
        node.update_policy(1, [PolicyRule("/app/bin")])

        # File is replaced while policy gen 1 is active.
        node.replace_file("/app/bin", b"version-2")
        gen1_handle = node.start_workload("/app/bin")

        # Roll back the *policy* to generation 0 with a new sequence.
        rolled = node.rollback_policy(0, [PolicyRule("/app/bin")])
        self.assertEqual(rolled.generation, 0)
        self.assertNotEqual(rolled.sequence, gen0_handle.policy_sequence)

        # Old quotes from either prior sequence are dead.
        for stale_handle in (gen0_handle, gen1_handle):
            with self.assertRaises(AppraisalError):
                node.read_through(stale_handle)

        # Re-measurement binds current (new) file to the rolled-back policy.
        recovered = node.start_workload("/app/bin")
        self.assertEqual(recovered.policy_generation, 0)
        self.assertEqual(recovered.content_digest, node.files.current_digest("/app/bin").content_digest)
        self.assertTrue(node.log.verify_chain())

    def test_failed_start_leaves_no_partial_trust(self):
        node = make_node()
        node.add_file("/app/bin", b"version-1")
        node.start_workload("/app/bin")
        node.replace_file("/app/bin", b"version-2")
        node.log.invalidate_path("/app/bin")

        before_pending = node.pending.count()
        handle = node.start_workload("/app/bin")
        self.assertEqual(node.pending.count(), before_pending)

        # Simulate a failed start by revoking the freshly issued handle.
        node.gate.revoke_handle(handle)
        event = node.log.get(handle.event_id)
        from ima_appraisal import MeasurementState

        self.assertEqual(event.state, MeasurementState.ABORTED)
        self.assertIsNone(node.log.latest_for("/app/bin"))
        self.assertEqual(node.pending.count(), 0)

        # Batch failure rolls back every member.
        node.add_file("/app/lib", b"lib-1")
        node.replace_file("/app/bin", b"version-3")
        with self.assertRaises(Exception):
            node.start_batch(["/app/lib", "/app/missing"])
        self.assertEqual(node.pending.count(), 0)

    def test_unaffected_workload_starts_normally(self):
        node = make_node()
        node.add_file("/app/bin", b"bin-1")
        node.add_file("/app/lib", b"lib-1")
        node.add_file("/tmp/scratch", b"scratch")
        lib_handle = node.start_workload("/app/lib")

        node.replace_file("/app/bin", b"bin-2")
        node.update_policy(2, [PolicyRule("/app/bin")])

        # /app/lib is no longer covered and /tmp was never covered.
        lib_again = node.start_workload("/app/lib")
        scratch = node.start_workload("/tmp/scratch")
        self.assertEqual(lib_again.content_digest, lib_handle.content_digest)
        self.assertEqual(scratch.content_digest, node.files.current_digest("/tmp/scratch").content_digest)

    def test_concurrent_replace_and_restart_never_mixes_state(self):
        node = make_node(rules=[PolicyRule("/app/bin")])
        node.add_file("/app/bin", b"v0")
        errors = []
        stop = threading.Event()

        def replacer():
            counter = 0
            while not stop.is_set():
                counter += 1
                node.replace_file("/app/bin", f"v{counter}".encode())

        def starter():
            try:
                for _ in range(200):
                    handle = node.start_workload("/app/bin")
                    current = node.files.current_digest("/app/bin")
                    live_sequence = node.live_policy.sequence
                    # The issued handle must describe the exact current state.
                    self.assertEqual(handle.content_digest, current.content_digest)
                    self.assertEqual(handle.file_version, current.version)
                    self.assertEqual(handle.policy_sequence, live_sequence)
                    event = node.log.get(handle.event_id)
                    self.assertEqual(event.content_digest, current.content_digest)
            except Exception as exc:  # pragma: no cover - failure reporting
                errors.append(exc)

        threads = [threading.Thread(target=replacer), threading.Thread(target=starter)]
        for thread in threads:
            thread.start()
        stop.set()
        for thread in threads:
            thread.join(timeout=10)

        self.assertEqual(errors, [])
        self.assertTrue(node.log.verify_chain())
        self.assertEqual(node.pending.count(), 0)

    def test_pending_registry_is_bounded(self):
        node = make_node(max_pending=2)
        node.add_file("/app/bin", b"v1")
        from ima_appraisal import PendingRecord

        node.pending.admit(PendingRecord(token="a", node_id="n1", path="/a", reason="x"))
        node.pending.admit(PendingRecord(token="b", node_id="n1", path="/b", reason="x"))
        with self.assertRaises(CapacityError):
            node.pending.admit(PendingRecord(token="c", node_id="n1", path="/c", reason="x"))


if __name__ == "__main__":
    unittest.main()
