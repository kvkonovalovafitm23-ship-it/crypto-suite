import unittest, tempfile, os
from pathlib import Path
from unittest.mock import patch
import sym, asym, hybrid
from errors import IntegrityError, BadPasswordError, KeyPolicyError

class CryptoSuiteTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.cwd = os.getcwd()
        os.chdir(self.tmp.name)
        for d in ("keys", "logs", "outputs"): Path(d).mkdir()
        self.password = "Unit-Test-Password!"
        self.kid = sym.create_key(self.password, max_uses=10)
        self.message = b"test payload"

    def tearDown(self):
        os.chdir(self.cwd); self.tmp.cleanup()

    def test_01_aes_gcm_roundtrip(self):
        self.assertEqual(sym.decrypt(sym.encrypt(self.message, self.kid, self.password), self.password), self.message)

    def test_02_aes_cbc_hmac_roundtrip(self):
        blob = sym.encrypt(self.message, self.kid, self.password, "CBC-HMAC")
        self.assertEqual(sym.decrypt(blob, self.password), self.message)

    def test_03_gcm_tamper_detected(self):
        blob = bytearray(sym.encrypt(self.message, self.kid, self.password)); blob[-1] ^= 1
        with self.assertRaises(IntegrityError): sym.decrypt(bytes(blob), self.password)

    def test_04_cbc_hmac_tamper_detected(self):
        blob = bytearray(sym.encrypt(self.message, self.kid, self.password, "CBC-HMAC")); blob[-1] ^= 1
        with self.assertRaises(IntegrityError): sym.decrypt(bytes(blob), self.password)

    def test_05_wrong_aes_password(self):
        blob = sym.encrypt(self.message, self.kid, self.password)
        with self.assertRaises(BadPasswordError): sym.decrypt(blob, "wrong")

    def test_06_rsa_oaep_roundtrip(self):
        priv, pub = asym.generate_rsa("alice", 2048, self.password)
        self.assertEqual(asym.rsa_decrypt(priv, asym.rsa_encrypt(pub, b"short"), self.password), b"short")

    def test_07_rsa_pss_signature(self):
        priv, pub = asym.generate_rsa("signer", 2048, self.password)
        sig = asym.sign(priv, self.message, self.password)
        self.assertTrue(asym.verify(pub, self.message, sig))
        self.assertFalse(asym.verify(pub, b"changed", sig))

    def test_08_ecdsa_signature(self):
        priv, pub = asym.generate_ecdsa("ec", "P-256", self.password)
        sig = asym.sign(priv, self.message, self.password)
        self.assertTrue(asym.verify(pub, self.message, sig))

    def test_09_hybrid_roundtrip(self):
        priv, pub = asym.generate_rsa("hybrid", 2048, self.password)
        package = hybrid.encrypt(pub, b"x" * 10000)
        self.assertEqual(hybrid.decrypt(priv, self.password, package), b"x" * 10000)

    def test_10_key_rotation(self):
        new_id = sym.rotate_key(self.kid, self.password)
        self.assertNotEqual(new_id, self.kid)
        import json
        data = json.loads(Path("keystore.json").read_text())
        self.assertEqual(data[self.kid]["status"], "retired")
        self.assertEqual(data[new_id]["status"], "active")

    def test_11_key_use_limit(self):
        limited = sym.create_key(self.password, max_uses=1)
        sym.encrypt(b"one", limited, self.password)
        with self.assertRaises(KeyPolicyError): sym.encrypt(b"two", limited, self.password)

if __name__ == "__main__": unittest.main()
