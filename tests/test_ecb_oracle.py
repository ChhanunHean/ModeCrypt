import unittest

from modecrypt.attacks.ecb.oracle import ECBOracle, PrefixedECBOracle, ProfileOracle


class EcbOracleTests(unittest.TestCase):
    def test_ecb_oracle_appends_secret_deterministically(self):
        oracle = ECBOracle(b"topsecret")
        self.assertEqual(oracle.encrypt(b"same input"), oracle.encrypt(b"same input"))

    def test_ecb_oracle_different_key_different_ciphertext(self):
        o1 = ECBOracle(b"topsecret", key=b"0" * 16)
        o2 = ECBOracle(b"topsecret", key=b"1" * 16)
        self.assertNotEqual(o1.encrypt(b"x"), o2.encrypt(b"x"))

    def test_prefixed_oracle_has_a_prefix(self):
        oracle = PrefixedECBOracle(b"secret", prefix_len=9)
        self.assertEqual(len(oracle._prefix), 9)

    def test_profile_oracle_sanitizes_email(self):
        oracle = ProfileOracle()
        ct = oracle.profile_for("a@b.com&role=admin")
        fields = oracle.parse_role(ct)
        self.assertEqual(fields["role"], "user")
        self.assertTrue(
            "roleadmin" in fields["email"] or fields["email"] == "a@b.comroleadmin"
        )


if __name__ == "__main__":
    unittest.main()
