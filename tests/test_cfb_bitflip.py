import unittest

from modecrypt.attacks.cfb.analyze import analyze_bit_flip, classify
from modecrypt.attacks.cfb.attack import flip_byte, forge_admin
from modecrypt.attacks.cfb.oracle import (
    MAC_LEN,
    AuthenticatedCFBTokenOracle,
    CFBTokenOracle,
)


class CfbBitFlipTests(unittest.TestCase):
    def test_round_trip(self):
        oracle = CFBTokenOracle()
        blob = oracle.make_token("guest")
        self.assertEqual(oracle.fields(blob)["user"], "guest")
        self.assertIs(oracle.is_admin(blob), False)

    def test_forge_admin_escalates(self):
        oracle = CFBTokenOracle()
        forged = forge_admin(oracle.make_token("guest"))
        self.assertIs(oracle.is_admin(forged), True)

    def test_forge_leaves_username_intact(self):
        oracle = CFBTokenOracle()
        forged = forge_admin(oracle.make_token("guest"))
        self.assertEqual(oracle.fields(forged)["user"], "guest")

    def test_flip_byte_formula(self):
        self.assertEqual(
            flip_byte(bytes([0x30]), 0, ord("0"), ord("1")), bytes([0x31])
        )

    def test_oracle_sanitizes_injection(self):
        oracle = CFBTokenOracle()
        blob = oracle.make_token("x&admin=1")
        self.assertIs(oracle.is_admin(blob), False)

    def test_malleability_targeted_and_collateral(self):
        plaintext = b"A" * 16 + b"B" * 16 + b"C" * 16
        result = analyze_bit_flip(plaintext, flip_index=2)
        self.assertIs(result["targeted_change"], True)
        self.assertGreater(result["next_block_corrupted_bytes"], 0)
        self.assertTrue(classify(result).startswith("CFB malleability observed"))

    def test_flip_in_last_block_has_no_collateral(self):
        plaintext = b"A" * 16 + b"hello"
        result = analyze_bit_flip(plaintext, flip_index=16)
        self.assertIs(result["targeted_change"], True)
        self.assertIs(result["next_block_exists"], False)
        self.assertEqual(result["next_block_corrupted_bytes"], 0)

    def test_analyze_rejects_bad_index(self):
        with self.assertRaises(ValueError):
            analyze_bit_flip(b"short", flip_index=999)

    def test_authenticated_round_trip_ok(self):
        oracle = AuthenticatedCFBTokenOracle()
        blob = oracle.make_token("guest")
        self.assertIs(oracle.is_admin(blob), False)

    def test_authenticated_oracle_rejects_tampering(self):
        oracle = AuthenticatedCFBTokenOracle()
        blob = oracle.make_token("guest")
        body_end = len(blob) - MAC_LEN
        tampered = bytearray(blob)
        tampered[body_end - 1] ^= ord("0") ^ ord("1")
        with self.assertRaises(ValueError):
            oracle.is_admin(bytes(tampered))


if __name__ == "__main__":
    unittest.main()
