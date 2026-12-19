import json, sys, time, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from proofline import redact, verify

class Hostile(unittest.TestCase):
    def assertGone(self, text, *secrets):
        out, receipt = redact(text)
        for s in secrets:
            self.assertNotIn(s, out)
            self.assertNotIn(s, json.dumps(receipt))
        ok, why = verify(out, receipt)
        self.assertTrue(ok, why)
        return out, receipt

    # --- prefixed provider tokens ---
    def test_github_tokens(self):
        pat = "ghp_" + "A1" * 18
        self.assertGone(pat, pat)
        self.assertGone("github_pat_11ABCDEFG0aBcDeFgHiJkLmNoPqRsTuVwXyZ_1234567890abcdefghijklmnop",
                        "github_pat_11ABCDEFG0aBcDeFgHiJkLmNoPqRsTuVwXyZ_1234567890abcdefghijklmnop")
    def test_slack_stripe_google(self):
        self.assertGone("xoxb-123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUv",
                        "xoxb-123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUv")
        self.assertGone("sk_live_51H7example1234567890abcd", "sk_live_51H7example1234567890abcd")
        google = "AIza" + "SyA-1234567890abcdefghijklmnopqrstu"
        self.assertGone(google, google)
    def test_aws_secret_kv(self):
        self.assertGone("aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")
    def test_basic_auth_and_bearer_colon(self):
        self.assertGone("Authorization: Basic dXNlcjpwYXNzd29yZA==", "dXNlcjpwYXNzd29yZA==")
        self.assertGone("Bearer: abc123token456", "abc123token456")
    def test_basic_word_not_redacted(self):
        out, r = redact("Basic authentication is required here")
        self.assertEqual(out, "Basic authentication is required here")

    # --- cards / ssn / phone / ipv6 ---
    def test_card_formats(self):
        self.assertGone("4242-4242-4242-4242", "4242-4242-4242-4242")
        self.assertGone("3782 822463 10005", "3782 822463 10005")
        self.assertGone("4242424242424242", "4242424242424242")
    def test_ssn_separators(self):
        self.assertGone("ssn 123 45 6789", "123 45 6789")
        self.assertGone("ssn 123.45.6789", "123.45.6789")
    def test_phone_and_ipv6(self):
        self.assertGone("call +1 (555) 123-4567 now", "(555) 123-4567")
        self.assertGone("addr 2001:0db8:85a3:0000:0000:8a2e:0370:7334 end",
                        "2001:0db8:85a3:0000:0000:8a2e:0370:7334")
        self.assertGone("addr fe80::1ff:fe23:4567 end", "fe80::1ff:fe23:4567")
    def test_time_and_version_not_redacted(self):
        out, _ = redact("at 12:34:56 version 1.2.3 build 2026-12-18")
        self.assertIn("12:34:56", out); self.assertIn("1.2.3", out)

    # --- env / connection strings / quoted values ---
    def test_env_quoted_with_spaces(self):
        self.assertGone('PASSWORD="my secret pass phrase"', "my secret pass phrase")
        self.assertGone("API_KEY='quoted secret value'", "quoted secret value")
    def test_env_export_and_conn_strings(self):
        self.assertGone("export DATABASE_URL=postgres://u:p4ssw0rd@h/db", "p4ssw0rd")
        self.assertGone("Server=db;User Id=admin;Password=S3cret!Pass;", "S3cret!Pass")
        self.assertGone("mongodb+srv://admin:p%40ssw0rd@cluster.mongodb.net/db", "p%40ssw0rd")
        self.assertGone("redis://:authpassword123@127.0.0.1:6379/0", "authpassword123")
    def test_url_query_and_fragment_token(self):
        self.assertGone("https://x.io/?token=abc123secret&next=/home", "abc123secret")
        self.assertGone("https://x.io/cb#access_token=fragmentsecret123", "fragmentsecret123")
    def test_cookie_session(self):
        self.assertGone("Cookie: session=abc123sessionsecret; theme=dark", "abc123sessionsecret")
    def test_xml_password(self):
        self.assertGone("<password>xmlsecret123</password>", "xmlsecret123")
    def test_json_escaped_quote_value(self):
        self.assertGone(r'{"password":"sec\"ret123456"}', r'sec\"ret123456', "ret123456")
    def test_nested_json(self):
        self.assertGone('{"a":{"b":{"api_key":"nestedsecret123","list":[{"password":"deepsecret456"}]}}}',
                        "nestedsecret123", "deepsecret456")
    def test_multiline_single_quoted_secret(self):
        self.assertGone("secret='line1\nline2secret'", "line2secret")

    # --- private keys ---
    def test_private_key_variants(self):
        self.assertGone("-----BEGIN EC PRIVATE KEY-----\nMHQsecret\n-----END EC PRIVATE KEY-----", "MHQsecret")
        self.assertGone("-----BEGIN OPENSSH PRIVATE KEY-----\nb3Blsecret\n-----END OPENSSH PRIVATE KEY-----", "b3Blsecret")
    def test_private_key_truncated(self):
        self.assertGone("-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n(no end marker)",
                        "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC")
    def test_many_begin_headers_fast(self):
        t = "-----BEGIN PRIVATE KEY-----\n" * 2000
        s = time.time(); redact(t); self.assertLess(time.time() - s, 5)

    # --- unicode tricks ---
    def test_zero_width_in_key_and_value(self):
        self.assertGone("api\u200b_key=supersecret123", "supersecret123")
        out, _ = self.assertGone("api_key=abc\u200bdef123456", "def123456")
    def test_homoglyph_key(self):
        self.assertGone("\u0430pi_key=supersecret123", "supersecret123")  # Cyrillic а
    def test_fullwidth_key(self):
        self.assertGone("\uff41\uff50\uff49\uff3f\uff4b\uff45\uff59\uff1dsupersecret123", "supersecret123")

    # --- hostile shapes ---
    def test_crlf(self):
        out, r = self.assertGone("api_key=secret123\r\npassword=hunter2secret\r\n",
                                 "secret123", "hunter2secret")
        self.assertEqual(r["count"], 2)
        self.assertEqual([e["line"] for e in r["entries"]], [1, 2])
    def test_binary_garbage(self):
        self.assertGone("\x00\x01\x02api_key=binsecret123\x00\xff\xfe", "binsecret123")
    def test_very_long_line_secret_at_end(self):
        self.assertGone("x" * 500000 + " api_key=tailsecret123", "tailsecret123")
    def test_many_secrets_line_numbers(self):
        text = "\n".join(f"line{i} api_key=secretvalue{i}" for i in range(500))
        out, r = redact(text)
        self.assertEqual(r["count"], 500)
        self.assertEqual(r["entries"][499]["line"], 500)
        self.assertTrue(verify(out, r)[0])

class VerifyHostile(unittest.TestCase):
    def setUp(self):
        self.out, self.receipt = redact("api_key=supersecret1 mail a@b.com")
    def test_malformed_receipts_fail_not_crash(self):
        bads = [[], "x", None, {"entries": "nope"}, {"entries": ["x"]},
                {"output_sha256": self.receipt["output_sha256"],
                 "entries": [{k: v for k, v in self.receipt["entries"][0].items() if k != "line"}],
                 "head": "x", "count": 1}]
        for bad in bads:
            ok, _ = verify(self.out, bad)
            self.assertFalse(ok, bad)
    def test_extra_entry_field_fails(self):
        bad = json.loads(json.dumps(self.receipt)); bad["entries"][0]["note"] = "hi"
        self.assertFalse(verify(self.out, bad)[0])
    def test_reordered_entries_fail(self):
        bad = json.loads(json.dumps(self.receipt)); bad["entries"] = bad["entries"][::-1]
        self.assertFalse(verify(self.out, bad)[0])

if __name__ == "__main__":
    unittest.main()
