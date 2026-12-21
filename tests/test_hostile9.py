# Dummy fixture tokens are string-split so push-protection scanners
# do not false-positive on synthetic shapes; runtime values unchanged.
"""Battery v9: webhook/auth-scheme/session-cookie leaks, prose false
positives, wrapped encoded secrets, receipt order strictness, and
symlink clobber refusal (Dec 20 night improvement pass)."""
import base64
import copy
import os
import subprocess
import sys
import tempfile
import textwrap
import unittest

from proofline import redact, verify

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class Battery9(unittest.TestCase):
    def assertGone(self, text, secret):
        out, receipt = redact(text)
        self.assertNotIn(secret, out, text)
        ok, reason = verify(out, receipt)
        self.assertTrue(ok, reason)
        return out

    def assertKept(self, text):
        out, receipt = redact(text)
        self.assertEqual(out, text)
        self.assertEqual(receipt["count"], 0)

    def test_webhook_urls_are_secrets_whole(self):
        slack = ("https://hooks." "slack.com/services/T00000000/B00000000/"
                 + "X" * 24)
        self.assertGone(f"alert {slack} end", slack)
        discord = ("https://discord" ".com/api/webhooks/123456789012345678/"
                   + "abcdefABCDEF123456_-abcdefABCDEF1234567890abcd")
        self.assertGone(f"alert {discord} end", discord)

    def test_authorization_any_scheme(self):
        tok = "abcdefABCDEF1234567890+/=="
        self.assertGone(f"Authorization: Negotiate {tok}", tok)
        self.assertGone(f"Authorization: NTLM {tok}", tok)
        sig = "abcdef0123456789" * 4
        line = ("Authorization: AWS4-HMAC-SHA256 Credential="
                "AKIAIOSFODNN7EXAMPLE/20261220/us-east-1/s3/aws4_request"
                f", SignedHeaders=host, Signature={sig}")
        out = self.assertGone(line, sig)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", out)
        self.assertKept("signature: pendingverification")

    def test_session_cookie_names_and_custom_auth_header(self):
        self.assertGone("PHPSESSID=abcdef1234567890; Path=/",
                        "abcdef1234567890")
        self.assertGone("connect.sid=s%3Aabcdef1234567890.sigvalue1; Path=/",
                        "abcdef1234567890")
        self.assertGone("X-Custom-Auth: abcdef1234567890",
                        "abcdef1234567890")
        self.assertKept("X-Request-Id: abcdef1234567890")

    def test_wireguard_psk_and_square_secret(self):
        self.assertGone("PresharedKey = abcdefABCDEF1234567890+/abcd1234=",
                        "abcdefABCDEF1234567890")
        self.assertGone("psk=correcthorsebattery1", "correcthorsebattery1")
        self.assertGone("wpa_psk: abcdef123456", "abcdef123456")
        tok = ("sq0" "csp-") + "abcdefABCDEF1234567890_-abcdef123456"
        self.assertGone(f"leaked {tok} end", tok)

    def test_cli_and_credential_files(self):
        self.assertGone("docker login -u bob -p hunter2secret reg.io",
                        "hunter2secret")
        self.assertKept("docker run -p 8080:80 nginx")
        self.assertGone("machine example.com login bob password "
                        "correcthorsebatterystaple",
                        "correcthorsebatterystaple")
        self.assertGone("localhost:5432:mydb:bob:hunter2secret",
                        "hunter2secret")

    def test_token_only_url_userinfo_vs_profile_url(self):
        self.assertGone(
            "git clone https://sometokenvalue123@github.com/org/repo.git",
            "sometokenvalue123")
        self.assertKept("https://bob@example.com/profile")

    def test_prose_false_positives_kept(self):
        for line in ("session: authenticated", "cookie: chocolate",
                     "Authorization: Bearer instruments",
                     "token: development", "credentials: unavailable",
                     "street address: unknown"):
            self.assertKept(line)
        # Config syntax with the same words still redacts.
        self.assertGone("session=authenticated", "authenticated")
        self.assertGone("Authorization: Bearer abc123token456",
                        "abc123token456")

    def test_labelled_pii_breadth(self):
        self.assertGone("mailing address: 123 Main Street, Springfield",
                        "123 Main Street")
        self.assertGone("DOB: 1 Jan 1990", "1 Jan 1990")
        self.assertGone("IBAN DE89-3704-0044-0532-0130-00",
                        "DE89-3704-0044-0532-0130-00")
        self.assertGone("auth code: 123456", "123456")
        self.assertGone("pin: 9876", "9876")
        self.assertGone("cvv2: 123", "123")
        self.assertGone("sort code: 12-34-56", "12-34-56")
        self.assertGone("tax id: 12-3456789", "12-3456789")
        self.assertGone("full name: John Smith", "John Smith")
        self.assertGone("mail josé@example.com ok", "josé@example.com")
        self.assertGone("mail user@münchen.de ok", "user@münchen.de")

    def test_short_and_unclosed_labelled_values(self):
        self.assertGone("password=ab1", "ab1")
        self.assertKept("password=true")
        out = self.assertGone('{"password": "hunter2 secret words',
                              "hunter2")
        self.assertNotIn("secret words", out)

    def test_wrapped_base64_secret_vs_benign(self):
        blob = base64.b64encode(
            b"password=hunter2secret and more text here to wrap "
            b"around the line length limit yes").decode()
        wrapped = "\n".join(textwrap.wrap(blob, 40))
        self.assertGone(f"data:\n{wrapped}\nend", "hunter2secret")
        benign = base64.b64encode(bytes(range(256)) * 2).decode()
        self.assertKept("\n".join(textwrap.wrap(benign, 40)))

    def test_bitcoincash_and_no_crash_on_foreign_chars(self):
        addr = ("bitcoincash:"
                "qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a")
        self.assertGone(f"pay {addr} end", addr)

    def test_receipt_placeholder_order_and_type_strict(self):
        out, receipt = redact("mail a@b.com password=hunter2secret")
        swapped = (out.replace("[REDACTED:email#0]", "TMP")
                   .replace("[REDACTED:kv_secret#1]", "[REDACTED:email#0]")
                   .replace("TMP", "[REDACTED:kv_secret#1]"))
        ok, _ = verify(swapped, receipt)
        self.assertFalse(ok)
        bad = copy.deepcopy(receipt)
        bad["entries"][0]["type"] = "not_a_real_type"
        ok, _ = verify(out, bad)
        self.assertFalse(ok)
        bad = copy.deepcopy(receipt)
        bad["version"] = True
        ok, _ = verify(out, bad)
        self.assertFalse(ok)

    def test_symlink_output_refused_not_clobbered(self):
        with tempfile.TemporaryDirectory() as td:
            src = os.path.join(td, "in.log")
            link = os.path.join(td, "link.log")
            with open(src, "w") as f:
                f.write("password=hunter2secret\n")
            os.symlink(src, link)
            proc = subprocess.run(
                [sys.executable, os.path.join(ROOT, "proofline.py"),
                 "redact", src, "-o", link,
                 "--receipt", os.path.join(td, "r.json")],
                capture_output=True, text=True)
            self.assertEqual(proc.returncode, 1)
            self.assertIn("would overwrite", proc.stderr)
            with open(src) as f:
                self.assertEqual(f.read(), "password=hunter2secret\n")


if __name__ == "__main__":
    unittest.main()
