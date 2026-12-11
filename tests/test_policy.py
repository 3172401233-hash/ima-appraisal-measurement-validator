import unittest

from ima_appraisal import PolicyRule, PolicyStore, RevokedGenerationError, PolicyError


class PolicyStoreTests(unittest.TestCase):
    def test_monotonic_sequence_and_revocation(self):
        store = PolicyStore(initial_rules=[PolicyRule("/a")])
        first = store.live
        self.assertEqual(first.sequence, 0)
        self.assertFalse(first.revoked)

        second = store.activate(1, [PolicyRule("/a"), PolicyRule("/b")])
        self.assertEqual(second.sequence, 1)
        self.assertTrue(store.get(0).revoked)
        self.assertFalse(second.revoked)

        with self.assertRaises(RevokedGenerationError):
            store.assert_trusted(0)
        store.assert_trusted(1)

    def test_rollback_gets_fresh_sequence_and_old_sequence_stays_dead(self):
        store = PolicyStore(initial_rules=[PolicyRule("/a")])
        rules = [PolicyRule("/a")]
        store.activate(1, rules)
        rolled_back = store.rollback(0, rules)

        self.assertEqual(rolled_back.generation, 0)
        self.assertEqual(rolled_back.sequence, 2)
        self.assertFalse(rolled_back.revoked)
        # The original generation-0 sequence remains revoked.
        self.assertTrue(store.get(0).revoked)
        store.assert_trusted(2)
        with self.assertRaises(RevokedGenerationError):
            store.assert_trusted(0)

    def test_history_is_bounded(self):
        store = PolicyStore(max_versions=3)
        for generation in range(1, 10):
            store.activate(generation, [PolicyRule("/a")])
        self.assertLessEqual(len(store), 3)
        with self.assertRaises(PolicyError):
            store.get(0)

    def test_explicit_revoke(self):
        store = PolicyStore(initial_rules=[PolicyRule("/a")])
        activated = store.activate(1, [PolicyRule("/a")])
        store.revoke(activated.sequence)
        with self.assertRaises(RevokedGenerationError):
            store.assert_trusted(activated.sequence)


if __name__ == "__main__":
    unittest.main()
