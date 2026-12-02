"""Regression tests for the local AVA integration self-test."""

import contextlib
import io
import unittest
from unittest.mock import Mock, patch

from experiments import ava_integration_selftest as selftest


class AvaIntegrationSelftestTests(unittest.TestCase):
    def test_reference_values_and_crypto_output(self):
        y, q, digest, nonce, ciphertext, tag = selftest.run_selftest()
        self.assertEqual(y, ((199,), (435,)))
        self.assertEqual(q, ((53, 74), (111, 164)))
        self.assertEqual(digest, selftest.EXPECTED_HASH)
        self.assertEqual(len(nonce), 12)
        self.assertEqual(len(ciphertext), 45)
        self.assertEqual(len(tag), 16)

    def test_hash_mismatch_stops_before_encryption(self):
        with patch.object(selftest, "EXPECTED_HASH", "0" * 64):
            with patch.object(selftest.AESGCM, "generate_key") as generate_key:
                with self.assertRaisesRegex(ValueError, "AVE hash mismatch"):
                    selftest.run_selftest()
                generate_key.assert_not_called()

    def test_matrix_mismatch_stops_before_encryption(self):
        with patch.object(selftest, "X", ((2,), (1,))):
            with patch.object(selftest.AESGCM, "generate_key") as generate_key:
                with self.assertRaisesRegex(ValueError, "AVA/G15 reference mismatch"):
                    selftest.run_selftest()
                generate_key.assert_not_called()

    def test_cli_reports_failure(self):
        with patch.object(selftest, "EXPECTED_HASH", "0" * 64):
            with contextlib.redirect_stderr(io.StringIO()) as stderr:
                self.assertEqual(selftest.main(), 1)
            self.assertIn("AVE hash mismatch", stderr.getvalue())

    def test_crypto_rejects_an_implementation_that_accepts_altered_tags(self):
        aes = Mock()
        aes.encrypt.return_value = b"ciphertext" + bytes(16)
        aes.decrypt.return_value = (
            b'{"AVA":[[199],[435]],"Q":[[53,74],[111,164]]}'
        )
        with patch.object(selftest, "AESGCM", return_value=aes):
            with self.assertRaisesRegex(ValueError, "accepted an altered tag"):
                selftest.run_selftest()


if __name__ == "__main__":
    unittest.main()
