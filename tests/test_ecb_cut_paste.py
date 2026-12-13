import unittest

from modecrypt.attacks.ecb.cut_paste import forge_admin_profile
from modecrypt.attacks.ecb.oracle import ProfileOracle


class EcbCutPasteTests(unittest.TestCase):
    def test_forged_profile_has_admin_role(self):
        oracle = ProfileOracle()
        fields = oracle.parse_role(forge_admin_profile(oracle))
        self.assertEqual(fields["role"], "admin")

    def test_legitimate_profile_still_user(self):
        oracle = ProfileOracle()
        fields = oracle.parse_role(oracle.profile_for("someone@example.com"))
        self.assertEqual(fields["role"], "user")

    def test_forgery_works_with_different_keys(self):
        for _ in range(5):
            oracle = ProfileOracle()
            fields = oracle.parse_role(forge_admin_profile(oracle))
            self.assertEqual(fields["role"], "admin")


if __name__ == "__main__":
    unittest.main()
