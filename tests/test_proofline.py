# Dummy fixture tokens are string-split so push-protection scanners
# do not false-positive on synthetic shapes; runtime values unchanged.
import json, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from proofline import redact, verify

class Redact(unittest.TestCase):
    def assertGone(self, text, *secrets):
        out, receipt = redact(text)
        for s in secrets:
            self.assertNotIn(s, out)
            self.assertNotIn(s, json.dumps(receipt))
        ok, why = verify(out, receipt)
        self.assertTrue(ok, why)
        return out, receipt

    def test_kv_and_bearer(self):
        self.assertGone(('api_key=sk-' 'live-1234567890 Authorization: Bearer abc.def.ghi123456'),
                        ('sk' '-' 'live-1234567890'), "abc.def.ghi123456")
    def test_json_escaped(self):
        self.assertGone(r'{"user":"a@b.com","password":"hunter2secret"}',
                        "a@b.com", "hunter2secret")
    def test_email_inside_url_with_key(self):
        self.assertGone("GET https://x.io/cb?email=me@example.com&api_key=KEYKEYKEY1 HTTP/1.1",
                        "me@example.com", "KEYKEYKEY1")
    def test_url_credential_keeps_host(self):
        out, _ = self.assertGone("postgres://admin:s3cretpw@db.internal:5432/app", "s3cretpw")
        self.assertIn("db.internal", out)
    def test_card_luhn_only(self):
        out, r = self.assertGone("card 4242 4242 4242 4242 order 1234 5678 9012 3456",
                                 "4242 4242 4242 4242")
        self.assertIn("1234 5678 9012 3456", out)  # fails Luhn: not a card, kept
    def test_aws_jwt_ssn_ip(self):
        self.assertGone(('AKI' 'AIOSFODNN7EXAMPLE 123-45-6789 10.0.0.7 eyJ' 'hbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c'),
                        ('AKI' 'AIOSFODNN7EXAMPLE'), "123-45-6789", "10.0.0.7")
    def test_private_key_block(self):
        self.assertGone(('x\n---' '--BEGIN RSA PRIVATE KEY-----\nMIIsecret\n-----END RSA PRIVATE KEY-----\ny'),
                        "MIIsecret")
    def test_empty_and_clean_unchanged(self):
        for t in ("", "all quiet on the western front\n", "x" * 100000):
            out, r = redact(t)
            self.assertEqual(out, t); self.assertEqual(r["count"], 0)
            self.assertTrue(verify(out, r)[0])
    def test_boundaries_and_ansi(self):
        self.assertGone("\x1b[31mapi_key=STARTSECRET\x1b[0m tail password=ENDSECRET",
                        "STARTSECRET", "ENDSECRET")
    def test_unicode_around_secret(self):
        self.assertGone("🔥 clé api_key=ünïcodé-secret-42 🔥", "ünïcodé-secret-42")
    def test_overlap_no_double_count(self):
        _, r = redact("api_key=me@example.com")
        self.assertEqual(r["count"], 1)

class Verify(unittest.TestCase):
    def setUp(self):
        self.out, self.receipt = redact("api_key=supersecret1 mail a@b.com")
    def test_tampered_output_fails(self):
        self.assertFalse(verify(self.out + " ", self.receipt)[0])
    def test_tampered_entry_fails(self):
        bad = json.loads(json.dumps(self.receipt)); bad["entries"][0]["line"] = 99
        self.assertFalse(verify(self.out, bad)[0])
    def test_dropped_entry_fails(self):
        bad = json.loads(json.dumps(self.receipt)); bad["entries"] = bad["entries"][:1]
        self.assertFalse(verify(self.out, bad)[0])
    def test_receipt_never_contains_values(self):
        self.assertNotIn("supersecret1", json.dumps(self.receipt))

if __name__ == "__main__":
    unittest.main()
