"""Battery v4: judge-style attacks on the known gaps (multi-word
passphrases, obfuscated emails, split lines) plus a normal-log corpus
that must survive untouched (false positives lose Precision points)."""
import json, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from proofline import redact, verify

class Hostile4(unittest.TestCase):
    def assertGone(self, text, *secrets):
        out, receipt = redact(text)
        for s in secrets:
            self.assertNotIn(s, out)
            self.assertNotIn(s, json.dumps(receipt))
        self.assertTrue(verify(out, receipt)[0])
        return out, receipt

    def assertKept(self, text):
        out, receipt = redact(text)
        self.assertEqual(out, text)
        self.assertEqual(receipt["count"], 0)

    # --- leaks judges will try ---
    def test_multiword_passphrase(self):
        self.assertGone("password: correct horse battery staple",
                        "correct", "horse", "battery", "staple")
    def test_passphrase_label(self):
        self.assertGone("passphrase = alpha bravo charlie delta", "bravo", "delta")
    def test_password_policy_prose_kept(self):
        self.assertKept("password policy: minimum 12 characters required")
        self.assertKept("password: minimum length is twelve")
    def test_obfuscated_email_brackets(self):
        self.assertGone("mail bob [at] example [dot] com today", "bob")
    def test_obfuscated_email_parens(self):
        self.assertGone("mail bob(at)example.com today", "bob(at)example.com")
    def test_secret_is_value(self):
        self.assertGone("the secret is hunter2secretvalue ok", "hunter2secretvalue")
    def test_password_is_value(self):
        self.assertGone("her password is Tr0ub4dor&3 now", "Tr0ub4dor&3")
    def test_digest_response(self):
        self.assertGone('Authorization: Digest username="bob", '
                        'response="0123456789abcdef0123456789abcdef"',
                        "0123456789abcdef0123456789abcdef")
    def test_sshpass(self):
        self.assertGone("sshpass -p hunter2secret ssh host", "hunter2secret")
    def test_lowercase_aws_key(self):
        self.assertGone("key akiaiosfodnn7example end", "akiaiosfodnn7example")
    def test_split_line_value(self):
        self.assertGone("password=\n  hunter2secret\nnext", "hunter2secret")
    def test_labelled_dob(self):
        self.assertGone("dob: 10/19/1995 filed", "10/19/1995")
    def test_labelled_routing(self):
        self.assertGone("routing number: 021000021 sent", "021000021")
    def test_international_phone(self):
        self.assertGone("call +44 20 7946 0958 now", "+44 20 7946 0958")
    def test_x_api_key_header(self):
        self.assertGone("x-api-key: abc123def456ghi789", "abc123def456ghi789")
    def test_connection_strings(self):
        self.assertGone("amqp://guest:guestpass123@rabbit:5672/", "guestpass123")
        self.assertGone("mongodb+srv://user:p%40ssw0rd@cluster.example.net/db",
                        "p%40ssw0rd")

    # --- normal logs must survive (false-positive corpus) ---
    def test_normal_log_corpus_untouched(self):
        lines = [
            "2026-12-18T20:00:00.123Z INFO worker-3 job 4821 done in 312ms",
            "req=550e8400-e29b-41d4-a716-446655440000 status=200 bytes=5123",
            "commit da39a3ee5e6b4b0d3255bfef95601890afd80709 merged",
            "mac 00:1B:44:11:3A:B7 link up speed 1000Mbps",
            "version v1.2.3 build 20261218 channel stable",
            "order #1234567890123 total $1,234.56 items 3",
            "session timeout 30s token count 12345678",
            "the secret ingredient is love",
            "Basic authentication is enabled for this realm",
            "password reset email sent to user 42",
            "cpu 87.5% mem 12.3GB disk /dev/sda1 78% full",
            "GET /api/v2/users?page=3&limit=50 200 12ms",
            "lat 33.8573 lon -84.0218 zoom 12",
            "ratio 16:9 resolution 1920x1080 fps 60",
            "meeting at 12:30:45 duration 01:15:00",
        ]
        for line in lines:
            with self.subTest(line=line):
                self.assertKept(line)

    def test_receipt_tamper_variants(self):
        out, receipt = redact("password=hunter2secret mail a@b.co")
        bad = json.loads(json.dumps(receipt)); bad["entries"] = bad["entries"][::-1]
        self.assertFalse(verify(out, bad)[0])
        bad = json.loads(json.dumps(receipt)); bad["entries"][0]["len"] = 999
        self.assertFalse(verify(out, bad)[0])
        self.assertFalse(verify(out + " extra", receipt)[0])
        self.assertFalse(verify(out, {"entries": "nope"})[0])
        self.assertFalse(verify(out, None)[0])

if __name__ == "__main__":
    unittest.main()
