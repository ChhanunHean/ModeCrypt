import os
import unittest

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad

from modecrypt.attacks.ecb.byte_at_a_time import (
    confirm_ecb,
    find_block_size_and_extra_len,
    find_prefix_len,
    recover_secret,
)
from modecrypt.attacks.ecb.oracle import ECBOracle, PrefixedECBOracle

SECRET = b"flag{ecb_is_not_semantically_secure}"


class _CbcOracle:
    def __init__(self):
        self._key, self._iv = os.urandom(16), os.urandom(16)

    def encrypt(self, data: bytes) -> bytes:
        return AES.new(self._key, AES.MODE_CBC, self._iv).encrypt(pad(data + SECRET, 16))


class ByteAtATimeTests(unittest.TestCase):
    def test_find_block_size_and_extra_len(self):
        block_size, extra_len = find_block_size_and_extra_len(ECBOracle(SECRET))
        self.assertEqual(block_size, 16)
        self.assertEqual(extra_len, len(SECRET))

    def test_confirm_ecb_true_for_ecb_oracle(self):
        self.assertIs(confirm_ecb(ECBOracle(SECRET), 16), True)

    def test_confirm_ecb_false_for_cbc(self):
        self.assertIs(confirm_ecb(_CbcOracle(), 16), False)

    def test_recover_secret_exact(self):
        self.assertEqual(recover_secret(ECBOracle(SECRET)), SECRET)

    def test_recover_secret_various_lengths(self):
        for secret_len in (1, 15, 16, 17, 31, 32, 33):
            with self.subTest(secret_len=secret_len):
                secret = bytes((i * 7 + 3) % 256 for i in range(secret_len))
                self.assertEqual(recover_secret(ECBOracle(secret)), secret)

    def test_recover_secret_raises_on_non_ecb_oracle(self):
        with self.assertRaises(RuntimeError):
            recover_secret(_CbcOracle())

    def test_prefixed_oracle_end_to_end(self):
        oracle = PrefixedECBOracle(SECRET, prefix_len=11)
        block_size, _ = find_block_size_and_extra_len(oracle)
        prefix_len = find_prefix_len(oracle, block_size)
        self.assertEqual(prefix_len, 11)
        self.assertEqual(recover_secret(oracle, prefix_len=prefix_len), SECRET)

    def test_prefixed_oracle_various_prefix_lengths(self):
        for prefix_len in (0, 1, 15, 16, 17, 30):
            with self.subTest(prefix_len=prefix_len):
                oracle = PrefixedECBOracle(SECRET, prefix_len=prefix_len)
                block_size, _ = find_block_size_and_extra_len(oracle)
                found = find_prefix_len(oracle, block_size)
                self.assertEqual(found, prefix_len)
                self.assertEqual(recover_secret(oracle, prefix_len=found), SECRET)


if __name__ == "__main__":
    unittest.main()
