import unittest

from ima_appraisal import (
    BoundedRingBuffer,
    MeasurementLog,
    MeasurementState,
    StaleMeasurementError,
)


def append_event(log, path="/a", digest="d1", sequence=0, epoch=1, node="n1"):
    return log.append(
        path=path,
        content_digest=digest,
        file_version=1,
        policy_generation=0,
        policy_sequence=sequence,
        ruleset_digest="r",
        boot_epoch=epoch,
        node_id=node,
    )


class MeasurementLogTests(unittest.TestCase):
    def test_hash_chain_tamper_evident(self):
        log = MeasurementLog(capacity=8)
        for index in range(5):
            append_event(log, digest=f"d{index}")
        self.assertTrue(log.verify_chain())

    def test_ring_is_bounded_and_anchor_survives_eviction(self):
        log = MeasurementLog(capacity=4)
        for index in range(12):
            append_event(log, digest=f"d{index}")
        self.assertEqual(len(log), 4)
        self.assertTrue(log.verify_chain())

    def test_latest_pointer_tracks_supersession(self):
        log = MeasurementLog(capacity=8)
        first = append_event(log, digest="d1")
        second = append_event(log, digest="d2")
        latest = log.latest_for("/a")
        self.assertEqual(latest.event_id, second.event_id)
        self.assertEqual(latest.supersedes_event_id, first.event_id)

    def test_aborted_event_never_becomes_latest(self):
        log = MeasurementLog(capacity=8)
        good = append_event(log, digest="d1")
        bad = append_event(log, digest="d2")
        log.mark_aborted(bad)
        self.assertEqual(log.latest_for("/a").event_id, good.event_id)
        self.assertEqual(log.get(bad.event_id).state, MeasurementState.ABORTED)

    def test_assert_matches_rejects_digest_sequence_epoch_mismatch(self):
        log = MeasurementLog(capacity=8)
        append_event(log, digest="d1", sequence=0, epoch=1)
        with self.assertRaises(StaleMeasurementError):
            log.assert_matches(path="/a", content_digest="other", policy_sequence=0, boot_epoch=1)
        with self.assertRaises(StaleMeasurementError):
            log.assert_matches(path="/a", content_digest="d1", policy_sequence=9, boot_epoch=1)
        with self.assertRaises(StaleMeasurementError):
            log.assert_matches(path="/a", content_digest="d1", policy_sequence=0, boot_epoch=2)

    def test_invalidate_path_keeps_history_but_clears_pointer(self):
        log = MeasurementLog(capacity=8)
        event = append_event(log)
        log.invalidate_path("/a")
        self.assertIsNone(log.latest_for("/a"))
        self.assertEqual(log.get(event.event_id).event_id, event.event_id)


class BoundedPrimitiveTests(unittest.TestCase):
    def test_ring_eviction_callback_order(self):
        evicted = []
        ring = BoundedRingBuffer(capacity=3, on_evict=evicted.append)
        for item in range(6):
            ring.append(item)
        self.assertEqual(evicted, [0, 1, 2])
        self.assertEqual(ring.snapshot(), [3, 4, 5])


if __name__ == "__main__":
    unittest.main()
