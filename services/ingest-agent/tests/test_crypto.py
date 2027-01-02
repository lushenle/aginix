import os
import unittest

from app.crypto import SecretBox, build_credential_aad


class TestSecretBox(unittest.TestCase):
    def test_roundtrip_and_aad_tamper_rejected(self) -> None:
        key = os.urandom(32)
        box = SecretBox(key)
        self.assertNotIn(key.hex(), repr(box))

        aad = build_credential_aad("t1", "src_1", "github_pat")
        ct = box.encrypt("ghp_super_secret_token", aad)
        self.assertTrue(ct.startswith("v1:"))
        self.assertNotIn("ghp_super_secret_token", ct)
        self.assertEqual(box.decrypt(ct, aad), "ghp_super_secret_token")

        wrong_aad = build_credential_aad("t2", "src_1", "github_pat")
        with self.assertRaises(Exception):
            box.decrypt(ct, wrong_aad)

    def test_empty_and_invalid_key(self) -> None:
        box = SecretBox(b"0" * 32)
        self.assertEqual(box.encrypt("", "aad"), "")
        self.assertEqual(box.decrypt("", "aad"), "")
        with self.assertRaises(ValueError):
            SecretBox(b"short")


if __name__ == "__main__":
    unittest.main()
