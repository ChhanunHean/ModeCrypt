import unittest

from modecrypt.attacks.gcm import gcm as G
from modecrypt.attacks.gcm.authentication_analysis import analyze_authentication
from modecrypt.attacks.gcm.forbidden import forge_message, recover_h
from modecrypt.attacks.gcm.nonce_reuse import analyze_nonce_reuse

KEY = bytes.fromhex("00112233445566778899aabbccddeeff")
NONCE = bytes.fromhex("cafebabefacedbaddecaf888")


class FakeObservation:
    def __init__(self, accepted, status_code=200):
        self.accepted = accepted
        self.status_code = status_code
        self.body = b""


class AesTests(unittest.TestCase):
    def test_aes128_fips197_vector(self):
        round_keys = G._expand_key(
            bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        )
        encrypted = G.aes_encrypt_block(
            round_keys, bytes.fromhex("00112233445566778899aabbccddeeff")
        )
        self.assertEqual(encrypted.hex(), "69c4e0d86a7b0430d8cdb78070b4c55a")

    def test_aes_requires_sixteen_byte_key(self):
        with self.assertRaises(ValueError):
            G._expand_key(b"short")


class GcmVectorTests(unittest.TestCase):
    def test_empty_plaintext_vector(self):
        ciphertext, tag = G.gcm_encrypt(bytes(16), bytes(12), b"")
        self.assertEqual(ciphertext, b"")
        self.assertEqual(tag.hex(), "58e2fccefa7e3061367f1d57a4e7455a")

    def test_one_block_vector(self):
        ciphertext, tag = G.gcm_encrypt(bytes(16), bytes(12), bytes(16))
        self.assertEqual(ciphertext.hex(), "0388dace60b6a392f328c2b971b2fe78")
        self.assertEqual(tag.hex(), "ab6e47d42cec13bdf53a67b21257bddf")

    def test_aad_vector(self):
        key = bytes.fromhex("feffe9928665731c6d6a8f9467308308")
        nonce = bytes.fromhex("cafebabefacedbaddecaf888")
        plaintext = bytes.fromhex(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
            "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39"
        )
        aad = bytes.fromhex("feedfacedeadbeeffeedfacedeadbeefabaddad2")
        ciphertext, tag = G.gcm_encrypt(key, nonce, plaintext, aad)
        self.assertEqual(
            ciphertext.hex(),
            "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
            "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091",
        )
        self.assertEqual(tag.hex(), "5bc94fbc3221a5db94fae95ae7121a47")
        self.assertEqual(G.gcm_decrypt(key, nonce, ciphertext, tag, aad), plaintext)

    def test_decrypt_rejects_modified_tag(self):
        ciphertext, tag = G.gcm_encrypt(KEY, NONCE, b"hello")
        self.assertIsNone(G.gcm_decrypt(KEY, NONCE, ciphertext, bytes(16)))
        self.assertIsNone(G.gcm_decrypt(KEY, NONCE, ciphertext, tag[:8]))

    def test_ciphertext_and_tag_have_expected_lengths(self):
        ciphertext, tag = G.gcm_encrypt(KEY, NONCE, b"123456789")
        self.assertEqual(len(ciphertext), 9)
        self.assertEqual(len(tag), 16)


class FieldTests(unittest.TestCase):
    def test_field_axioms(self):
        values = [1, 2, 3, 0x1234567890ABCDEF, (1 << 127)]
        for value in values:
            self.assertEqual(G.gf_mul(value, G._IDENTITY), value)
            self.assertEqual(G.gf_sqrt(G.gf_mul(value, value)), value)
            if value:
                self.assertEqual(G.gf_mul(value, G.gf_inv(value)), G._IDENTITY)

    def test_zero_has_no_inverse(self):
        with self.assertRaises(ZeroDivisionError):
            G.gf_inv(0)


class NonceReuseTests(unittest.TestCase):
    def test_reuse_and_plaintext_recovery(self):
        first = G.GcmMessage(NONCE, *G.gcm_encrypt(KEY, NONCE, b"user=guest;role"))
        second = G.GcmMessage(NONCE, *G.gcm_encrypt(KEY, NONCE, b"user=admin;role"))

        analysis = analyze_nonce_reuse([first, second], {0: b"user=guest;role"})

        self.assertEqual(analysis.outcome, "SUCCESS")
        self.assertEqual(len(analysis.pairs), 1)
        self.assertEqual(analysis.recovered[0].plaintext, b"user=admin;role")

    def test_no_reuse(self):
        first = G.GcmMessage(NONCE, *G.gcm_encrypt(KEY, NONCE, b"a"))
        other_nonce = bytes.fromhex("000102030405060708090a0b")
        second = G.GcmMessage(other_nonce, *G.gcm_encrypt(KEY, other_nonce, b"b"))
        analysis = analyze_nonce_reuse([first, second])
        self.assertEqual(analysis.outcome, "FAILED")
        self.assertEqual(analysis.pairs, ())


class ForbiddenTests(unittest.TestCase):
    def test_recover_h_matches_the_real_key(self):
        round_keys = G._expand_key(KEY)
        true_h = int.from_bytes(G.aes_encrypt_block(round_keys, bytes(16)), "big")
        first = G.GcmMessage(NONCE, *G.gcm_encrypt(KEY, NONCE, b"user=guest;role"))
        second = G.GcmMessage(NONCE, *G.gcm_encrypt(KEY, NONCE, b"user=admin;role"))
        self.assertEqual(recover_h(first, second), true_h)

    def test_forged_tag_is_valid(self):
        first = G.GcmMessage(NONCE, *G.gcm_encrypt(KEY, NONCE, b"user=guest;role"))
        second = G.GcmMessage(NONCE, *G.gcm_encrypt(KEY, NONCE, b"user=admin;role"))
        forged, _h = forge_message(
            first,
            second,
            payload=b'{"admin":1}',
            known_plaintext=b"user=guest;role",
        )
        plaintext = G.gcm_decrypt(
            KEY, forged.nonce, forged.ciphertext, forged.tag, forged.aad
        )
        self.assertEqual(plaintext, b'{"admin":1}')

    def test_requires_same_nonce(self):
        first = G.GcmMessage(NONCE, *G.gcm_encrypt(KEY, NONCE, b"a" * 16))
        other = bytes.fromhex("000102030405060708090a0b")
        second = G.GcmMessage(other, *G.gcm_encrypt(KEY, other, b"b" * 16))
        with self.assertRaises(ValueError):
            recover_h(first, second)


class AuthAnalysisTests(unittest.TestCase):
    def test_strict_oracle_passes(self):
        def strict(message):
            ok = (
                G.gcm_decrypt(
                    KEY, message.nonce, message.ciphertext, message.tag, message.aad
                )
                is not None
            )
            return FakeObservation(ok, 200 if ok else 403)

        sample = G.GcmMessage(NONCE, *G.gcm_encrypt(KEY, NONCE, b"payload"))
        analysis = analyze_authentication(strict, sample)

        self.assertEqual(analysis.outcome, "FAILED")
        self.assertEqual(analysis.weak_checks, ())

    def test_weak_tag_prefix_is_detected(self):
        def weak(message):
            correct = G.gcm_tag(KEY, message.nonce, message.ciphertext, message.aad)
            ok = message.tag[:2] == correct[:2]
            return FakeObservation(ok, 200 if ok else 403)

        sample = G.GcmMessage(NONCE, *G.gcm_encrypt(KEY, NONCE, b"payload"))
        analysis = analyze_authentication(weak, sample)

        self.assertEqual(analysis.outcome, "SUCCESS")
        self.assertIn(
            "Tag modified", [check.name for check in analysis.weak_checks]
        )
        self.assertIn(
            "Tag truncated to 2 bytes",
            [check.name for check in analysis.weak_checks],
        )

    def test_rejected_baseline_is_unverified(self):
        sample = G.GcmMessage(NONCE, *G.gcm_encrypt(KEY, NONCE, b"payload"))
        analysis = analyze_authentication(
            lambda _message: FakeObservation(False, 403), sample
        )
        self.assertEqual(analysis.outcome, "UNVERIFIED")


if __name__ == "__main__":
    unittest.main()
