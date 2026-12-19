import json, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from proofline import redact, verify

class Hostile3(unittest.TestCase):
    def assertGone(self, text, *secrets):
        out, receipt = redact(text)
        for s in secrets:
            self.assertNotIn(s, out)
            self.assertNotIn(s, json.dumps(receipt))
        self.assertTrue(verify(out, receipt)[0])
        return out, receipt

    def test_authorization_token_scheme(self):
        self.assertGone("Authorization: Token abc123token456", "abc123token456")
    def test_curl_user_pass(self):
        out, _ = self.assertGone("curl -u admin:curlPass123 https://x.io", "curlPass123")
        self.assertIn("admin", out)
    def test_mysql_p_flag(self):
        self.assertGone("mysql -u root -pMySqlPass123 db", "MySqlPass123")
    def test_iban_valid_only(self):
        self.assertGone("iban DE89370400440532013000 end", "DE89370400440532013000")
        out, _ = redact("iban DE89370400440532013001 end")  # bad check digits
        self.assertIn("DE89370400440532013001", out)
    def test_pgp_private_key_block(self):
        self.assertGone("-----BEGIN PGP PRIVATE KEY BLOCK-----\nlQsecretbody\n-----END PGP PRIVATE KEY BLOCK-----",
                        "lQsecretbody")
    def test_certificate_kept(self):
        t = "-----BEGIN CERTIFICATE-----\nMIIcertbody\n-----END CERTIFICATE-----"
        out, r = redact(t); self.assertEqual(out, t)
    def test_url_encoded_kv(self):
        self.assertGone("password%3DencodedSecret123", "encodedSecret123")
        self.assertGone("api_key%3AencodedSecret123", "encodedSecret123")
    def test_json_null_not_a_secret(self):
        out, r = redact('{"password":null,"api_key":"realSecret123"}')
        self.assertIn("null", out); self.assertNotIn("realSecret123", out)
        self.assertEqual(r["count"], 1)
    def test_normal_log_untouched(self):
        t = ("2026-12-18T19:00:00Z INFO worker-3 processed 12345 rows in 1.234s status=200\n"
             "commit 07843f3a1b2c3d4e5f60718293a4b5c6d7e8f90a request 550e8400-e29b-41d4-a716-446655440000\n"
             "order 987654321 total 1234.56 mac aa:bb:cc:dd:ee:ff born 1995-10-19")
        out, r = redact(t); self.assertEqual(out, t); self.assertEqual(r["count"], 0)
    def test_prose_not_redacted(self):
        for t in ("password hint is fluffy", "the secret ingredient is love",
                  "token count: 12345678", "session timeout: 3600 seconds"):
            out, _ = redact(t); self.assertEqual(out, t, t)

if __name__ == "__main__":
    unittest.main()
