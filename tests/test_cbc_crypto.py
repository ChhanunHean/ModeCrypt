import unittest

from modecrypt.attacks.cbc import pkcs7
from modecrypt.attacks.cbc.oracle_detector import (
    OracleObservation,
    detect_padding_oracle,
)
from modecrypt.attacks.cbc.padding_oracle import PaddingOracleAttack, PaddingOracleError
from modecrypt.attacks.cbc.runner import CbcAttackPlan, run_cbc_attack

BLOCK_SIZE = 16
MODULUS = 1 << 128


class ToyBlockCipher:
    """Small invertible block transform used only to exercise CBC logic."""

    def __init__(self, key: bytes):
        self.multiplier = int.from_bytes(key, "big") | 1
        self.inverse = pow(self.multiplier, -1, MODULUS)

    def encrypt_block(self, block: bytes) -> bytes:
        value = int.from_bytes(block, "big")
        return ((value * self.multiplier + self.multiplier) % MODULUS).to_bytes(
            BLOCK_SIZE, "big"
        )

    def decrypt_block(self, block: bytes) -> bytes:
        value = int.from_bytes(block, "big")
        return (((value - self.multiplier) * self.inverse) % MODULUS).to_bytes(
            BLOCK_SIZE, "big"
        )

    def encrypt_cbc(self, iv: bytes, plaintext: bytes) -> bytes:
        data = pkcs7.pad(plaintext, BLOCK_SIZE)
        previous = iv
        output = bytearray()
        for offset in range(0, len(data), BLOCK_SIZE):
            block = bytes(
                a ^ b for a, b in zip(data[offset : offset + BLOCK_SIZE], previous)
            )
            previous = self.encrypt_block(block)
            output.extend(previous)
        return bytes(output)

    def decrypt_cbc(self, iv: bytes, ciphertext: bytes) -> bytes:
        previous = iv
        output = bytearray()
        for offset in range(0, len(ciphertext), BLOCK_SIZE):
            block = ciphertext[offset : offset + BLOCK_SIZE]
            decrypted = self.decrypt_block(block)
            output.extend(a ^ b for a, b in zip(decrypted, previous))
            previous = block
        return bytes(output)


def make_oracle(cipher: ToyBlockCipher):
    def oracle(token: bytes) -> bool:
        if len(token) <= BLOCK_SIZE or len(token) % BLOCK_SIZE:
            return False
        plaintext = cipher.decrypt_cbc(token[:BLOCK_SIZE], token[BLOCK_SIZE:])
        return pkcs7.is_valid_padding(plaintext, BLOCK_SIZE)

    return oracle


class Pkcs7Tests(unittest.TestCase):
    def test_pad_and_unpad_round_trip(self):
        for length in (0, 1, 15, 16, 17, 31):
            with self.subTest(length=length):
                data = bytes(range(length))
                padded = pkcs7.pad(data)
                self.assertEqual(len(padded) % BLOCK_SIZE, 0)
                self.assertEqual(pkcs7.unpad(padded), data)

    def test_full_block_of_padding_is_added(self):
        self.assertEqual(pkcs7.pad(b"A" * 16), b"A" * 16 + b"\x10" * 16)

    def test_malformed_padding_is_rejected(self):
        for data in (b"", b"A" * 15, b"A" * 15 + b"\x00", b"A" * 14 + b"\x02\x03"):
            with self.subTest(data=data):
                self.assertFalse(pkcs7.is_valid_padding(data))
                with self.assertRaises(ValueError):
                    pkcs7.unpad(data)


class PaddingOracleAttackTests(unittest.TestCase):
    def setUp(self):
        self.cipher = ToyBlockCipher(b"modecrypt-test-key")
        self.oracle = make_oracle(self.cipher)
        self.iv = b"\x11" * BLOCK_SIZE
        self.plaintext = b"role=user;session=0042;exp=9999"
        self.token = self.iv + self.cipher.encrypt_cbc(self.iv, self.plaintext)

    def test_detector_identifies_distinguishable_padding_errors(self):
        def observe(token: bytes) -> OracleObservation:
            return OracleObservation(accepted=self.oracle(token))

        detection = detect_padding_oracle(observe, self.token, attempts=2)

        self.assertEqual(detection.verdict, "PADDING_ORACLE")
        self.assertTrue(detection.is_padding_oracle)

    def test_detector_reports_no_oracle_when_everything_is_accepted(self):
        detection = detect_padding_oracle(
            lambda _token: OracleObservation(accepted=True),
            self.token,
            attempts=2,
        )
        self.assertEqual(detection.verdict, "NO_ORACLE")

    def test_decrypt_recovers_the_padded_plaintext(self):
        attack = PaddingOracleAttack(self.oracle)
        recovered = attack.decrypt_token(self.token)

        self.assertEqual(recovered, pkcs7.pad(self.plaintext))
        self.assertEqual(pkcs7.unpad(recovered), self.plaintext)
        self.assertGreater(attack.probes, 0)

    def test_parallel_workers_recover_the_same_plaintext(self):
        attack = PaddingOracleAttack(self.oracle, workers=8)
        recovered = attack.decrypt_token(self.token)

        self.assertEqual(recovered, pkcs7.pad(self.plaintext))
        self.assertGreater(attack.probes, 0)

    def test_progress_callback_reports_each_recovered_position(self):
        seen: list[tuple[int, int]] = []
        attack = PaddingOracleAttack(
            self.oracle,
            progress=lambda done, total: seen.append((done, total)),
        )

        attack.encrypt_token(b"hello")

        self.assertEqual(len(seen), BLOCK_SIZE)
        self.assertEqual(seen[0], (1, BLOCK_SIZE))
        self.assertEqual(seen[-1], (BLOCK_SIZE, BLOCK_SIZE))

    def test_progress_is_optional(self):
        attack = PaddingOracleAttack(self.oracle)
        self.assertIsNone(attack.progress)

    def test_cbc_r_encrypts_an_exact_block_multiple(self):
        attack = PaddingOracleAttack(self.oracle)
        desired = b"role=admin;session=0042;exp=9999"
        self.assertEqual(len(desired) % BLOCK_SIZE, 0)

        forged = attack.encrypt_token(desired, pad=False)
        self.assertEqual(
            self.cipher.decrypt_cbc(forged[:BLOCK_SIZE], forged[BLOCK_SIZE:]),
            desired,
        )

    def test_forged_token_keeps_padding_valid_for_the_original_length(self):
        attack = PaddingOracleAttack(self.oracle)
        recovered = pkcs7.unpad(attack.decrypt_token(self.token))
        modified = recovered.replace(b"role=user", b"role=admin").replace(
            b"exp=9999", b"exp=999"
        )
        self.assertEqual(len(modified), len(recovered))

        forged = attack.encrypt_token(modified, pad=True)
        decrypted = self.cipher.decrypt_cbc(forged[:BLOCK_SIZE], forged[BLOCK_SIZE:])

        self.assertEqual(pkcs7.unpad(decrypted), modified)
        self.assertTrue(self.oracle(forged))

    def test_unusable_oracle_raises_a_clear_error(self):
        attack = PaddingOracleAttack(lambda _token: False)
        with self.assertRaises(PaddingOracleError):
            attack.decrypt_token(self.token)

    def test_ciphertext_length_is_validated(self):
        attack = PaddingOracleAttack(self.oracle)
        with self.assertRaises(ValueError):
            attack.decrypt(b"short", self.iv)
        with self.assertRaises(ValueError):
            attack.decrypt_token(self.iv)


class CbcRunnerTests(unittest.TestCase):
    def setUp(self):
        self.cipher = ToyBlockCipher(b"modecrypt-test-key")
        self.oracle = make_oracle(self.cipher)
        self.iv = b"\x11" * BLOCK_SIZE
        self.plaintext = b"role=user;session=0042;exp=9999"
        self.token = self.iv + self.cipher.encrypt_cbc(self.iv, self.plaintext)

    def test_admin_check_success_is_reported_as_success(self):
        def transform(data: bytes) -> bytes:
            return data.replace(b"role=user", b"role=admin").replace(
                b"exp=9999", b"exp=999"
            )

        def verify(token: bytes) -> bool:
            plaintext = pkcs7.unpad(
                self.cipher.decrypt_cbc(token[:BLOCK_SIZE], token[BLOCK_SIZE:])
            )
            return b"role=admin" in plaintext

        result = run_cbc_attack(
            self.token,
            self.oracle,
            CbcAttackPlan("Gain admin-only access", transform, verify),
        )

        self.assertEqual(result.mode, "CBC")
        self.assertEqual(result.status, "SUCCESS")
        self.assertTrue(any("forged" in item for item in result.evidence))

    def test_admin_denial_is_reported_as_failed(self):
        result = run_cbc_attack(
            self.token,
            self.oracle,
            CbcAttackPlan(
                "Gain admin-only access",
                lambda data: data.replace(b"role=user", b"role=admin").replace(
                    b"exp=9999", b"exp=999"
                ),
                lambda _token: False,
            ),
        )
        self.assertEqual(result.status, "FAILED")

    def test_inconclusive_admin_check_is_unverified(self):
        result = run_cbc_attack(
            self.token,
            self.oracle,
            CbcAttackPlan(
                "Gain admin-only access",
                lambda data: data.replace(b"role=user", b"role=admin").replace(
                    b"exp=9999", b"exp=999"
                ),
                lambda _token: None,
            ),
        )
        self.assertEqual(result.status, "UNVERIFIED")

    def test_transform_that_changes_nothing_is_unverified(self):
        result = run_cbc_attack(
            self.token,
            self.oracle,
            CbcAttackPlan("Gain admin-only access", lambda data: data, lambda _token: True),
        )
        self.assertEqual(result.status, "UNVERIFIED")
        self.assertIn("transform did not change the plaintext", result.evidence)
