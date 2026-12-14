import os
import unittest

from Crypto.Cipher import AES

from modecrypt.attacks.ecb.detect import (
    best_candidate,
    classify,
    detect_ecb,
    find_repeated_blocks,
)


def ecb(pt: bytes, key: bytes | None = None) -> bytes:
    return AES.new(key or os.urandom(16), AES.MODE_ECB).encrypt(pt)


class DetectTests(unittest.TestCase):
    def test_flags_repeated_plaintext_under_ecb(self):
        r = find_repeated_blocks(ecb(b"A" * 64))
        self.assertEqual(r["total_blocks"], 4)
        self.assertEqual(r["duplicate_blocks"], 3)
        self.assertEqual(r["score"], 0.75)
        self.assertEqual(list(r["repeated"].values()), [[0, 1, 2, 3]])

    def test_does_not_flag_cbc_with_random_iv(self):
        ct = AES.new(os.urandom(16), AES.MODE_CBC, os.urandom(16)).encrypt(b"A" * 64)
        self.assertEqual(find_repeated_blocks(ct)["duplicate_blocks"], 0)

    def test_does_not_flag_random_data(self):
        self.assertEqual(find_repeated_blocks(os.urandom(1600))["duplicate_blocks"], 0)

    def test_pattern_a_b_a_c(self):
        a, b, c = b"A" * 16, b"B" * 16, b"C" * 16
        r = find_repeated_blocks(ecb(a + b + a + c))
        self.assertEqual(r["duplicate_blocks"], 1)
        self.assertEqual(r["score"], 0.25)
        self.assertEqual(list(r["repeated"].values()), [[0, 2]])

    def test_empty_and_short_input(self):
        for data in (b"", b"short"):
            with self.subTest(data=data):
                r = find_repeated_blocks(data)
                self.assertEqual(r["total_blocks"], 0)
                self.assertEqual(r["score"], 0.0)

    def test_misaligned_repeat_is_missed(self):
        chunk = os.urandom(16)
        pt = os.urandom(5) + chunk + chunk + os.urandom(11)
        self.assertEqual(len(pt) % 16, 0)
        self.assertEqual(find_repeated_blocks(ecb(pt))["duplicate_blocks"], 0)

    def test_length_multiple_flag(self):
        self.assertIs(find_repeated_blocks(os.urandom(33))["ciphertext_len_multiple"], False)
        self.assertIs(find_repeated_blocks(os.urandom(32))["ciphertext_len_multiple"], True)

    def test_invalid_block_size(self):
        with self.assertRaises(ValueError):
            find_repeated_blocks(b"x" * 16, 0)

    def test_detect_ecb_skips_sizes_that_do_not_fit(self):
        sizes = [r["block_size"] for r in detect_ecb(os.urandom(24))]
        self.assertEqual(sizes, [8])

    def test_best_candidate_prefers_larger_block_size(self):
        results = detect_ecb(ecb(b"A" * 64))
        self.assertEqual({r["block_size"] for r in results}, {16, 8})
        self.assertEqual(best_candidate(results)["block_size"], 16)

    def test_best_candidate_none_when_no_duplicates(self):
        self.assertIsNone(best_candidate(detect_ecb(os.urandom(64))))

    def test_classify_wording(self):
        self.assertTrue(classify(find_repeated_blocks(ecb(b"A" * 64))).startswith("ECB candidate"))
        self.assertTrue(classify(find_repeated_blocks(os.urandom(64))).startswith("Inconclusive"))


if __name__ == "__main__":
    unittest.main()
