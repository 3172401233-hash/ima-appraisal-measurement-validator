import unittest

from ima_appraisal import AttestationError, AttestationVerifier, Node, PolicyRule, build_quote


class AttestationTests(unittest.TestCase):
    def _node(self):
        node = Node("n1", "secret", initial_rules=[PolicyRule("/app/bin")])
        node.add_file("/app/bin", b"v1")
        return node

    def test_quote_roundtrip_and_binding_check(self):
        node = self._node()
        handle = node.start_workload("/app/bin")

        current = node.files.current_digest("/app/bin")
        node.verifier.verify_binding(
            handle.quote,
            content_digest=current.content_digest,
            file_version=current.version,
            policy_sequence=node.live_policy.sequence,
            ruleset_digest=node.live_policy.ruleset_digest,
        )

    def test_replay_is_rejected(self):
        node = self._node()
        handle = node.start_workload("/app/bin")
        node.accept_remote_quote(handle.quote)
        with self.assertRaises(AttestationError):
            node.accept_remote_quote(handle.quote)

    def test_old_boot_epoch_quote_is_rejected(self):
        node = self._node()
        old_handle = node.start_workload("/app/bin")
        old_quote = old_handle.quote

        # Another node observes a newer boot generation from this node.
        peer = Node("peer", "peer-secret")
        peer.observe_remote_epoch("n1", node.boot_epoch, secret="secret")
        peer.accept_remote_quote(old_quote)

        node.reboot()
        peer.observe_remote_epoch("n1", node.boot_epoch)
        with self.assertRaises(AttestationError):
            peer.accept_remote_quote(old_quote)

        # A quote from the new boot epoch is accepted.
        new_handle = node.start_workload("/app/bin")
        peer.accept_remote_quote(new_handle.quote)

    def test_tampered_signature_rejected(self):
        node = self._node()
        handle = node.start_workload("/app/bin")
        import dataclasses

        forged = dataclasses.replace(handle.quote, content_digest="0" * 64)
        with self.assertRaises(AttestationError):
            node.accept_remote_quote(forged)

    def test_quote_for_revoked_policy_fails_binding(self):
        node = self._node()
        handle = node.start_workload("/app/bin")
        node.update_policy(1, [PolicyRule("/app/bin")])
        with self.assertRaises(AttestationError):
            node.verifier.verify_binding(
                handle.quote,
                content_digest=handle.content_digest,
                file_version=handle.file_version,
                policy_sequence=node.live_policy.sequence,
                ruleset_digest=node.live_policy.ruleset_digest,
            )


if __name__ == "__main__":
    unittest.main()
