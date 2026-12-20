# Dummy fixture tokens are string-split so push-protection scanners
# do not false-positive on synthetic shapes; runtime values unchanged.
"""Battery v8: competitor-principle gaps (Dec 19 research, no copying).

Principles applied from public secret-scanner/PII practice: prefixed
provider formats are high-precision; publishable keys are public by
design and stay; context labels (cvv/pin/otp/seed) raise a bare number
to a secret; encoded key names (HTML entity / unicode escape) are
normalised for detection like homoglyphs already were.
All fixture values are dummy shapes invented for these tests.
"""
import unittest

from proofline import redact, verify


class Battery8(unittest.TestCase):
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

    def test_new_provider_prefixes(self):
        body = "Zx9Qw8Er7Ty6Ui5Op4As3Df2Gh1Jk"
        for tok in (
            ('cfk' '_') + body + "Zx9Qw8Er7T",
            ('cfu' 't_') + body + "Zx9Qw8Er7T",
            ('cfa' 't_') + body + "Zx9Qw8Er7T",
            ('cfa' 'st_') + body + "Zx9Qw8Er7T",
            ('cfo' 'at_') + body + "Zx9Qw8Er7T",
            ('sb_' 'secret_') + body,
            ("r" "e_") + body,
            ('sq0' 'atp-') + body,
            ('FLW' 'SECK_TEST-') + body.lower() + "-X",
            ('GOC' 'SPX-') + body,
            ('ppl' 'x-') + body,
            ("da" "pi") + "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6",
            ('vcp' '_') + body,
            ('AGE' '-SECRET-KEY-1') + "QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L" * 2,
        ):
            self.assertGone(f"leaked {tok} end", tok)

    def test_publishable_keys_kept(self):
        body = "Zx9Qw8Er7Ty6Ui5Op4As3Df2"
        self.assertKept("stripe " + "pk" + "_live_" + body + " in frontend config")
        self.assertKept("supabase " + "sb" + "_publishable_" + body + " in frontend")
        self.assertKept("age1" + "qpzry9x8gf2tvdw0s3jn54khce6mua7l" * 2)

    def test_generic_env_slug_convention(self):
        tok = ('acm' 'e_live_Zx9Qw8Er7Ty6Ui5Op4As3Df2')
        self.assertGone(f"key {tok} end", tok)
        tok2 = ('mya' 'pp_prod_Zx9Qw8Er7Ty6Ui5Op4As3Df2')
        self.assertGone(f"key {tok2} end", tok2)
        # Ordinary identifiers with env words but no entropy stay.
        self.assertKept("build_prod_20261219_release_notes_final")
        self.assertKept("feature_test_branch_name_here_ok")

    def test_labelled_short_codes(self):
        self.assertGone("cvv: 123", "123")
        self.assertGone("card_cvv=987", "987")
        self.assertGone("cvc 4567", "4567")
        self.assertGone("PIN: 9876", "9876")
        self.assertGone("OTP is 123456", "123456")
        self.assertGone("otp: 123456", "123456")
        # Prose mentioning the labels without a code stays.
        self.assertKept("enter your pin to continue")
        self.assertKept("cvv field is required at checkout")

    def test_seed_and_sshpass_and_k8s_pair(self):
        phrase = ("abandon ability able about above absent absorb "
                  "abstract absurd abuse access accident")
        self.assertGone(f"seed: {phrase}", phrase)
        self.assertGone(f"wallet seed: {phrase}", phrase)
        self.assertGone("SSHPASS=hunter2hunter2 ssh host", "hunter2hunter2")
        self.assertGone("- name: API_KEY\n  value: abc123def456ghi789",
                        "abc123def456ghi789")
        self.assertGone('- name: DB_PASSWORD\n  value: "hunter2hunter2"',
                        "hunter2hunter2")
        # Benign k8s env pair stays.
        self.assertKept("- name: LOG_LEVEL\n  value: debug")

    def test_triple_quoted_secret(self):
        self.assertGone('password = """hunter2\nhunter2"""', "hunter2")
        self.assertGone("password = '''hunter2\nhunter2'''", "hunter2")

    def test_encoded_key_names(self):
        self.assertGone("pass&#119;ord=hunter2hunter2", "hunter2hunter2")
        self.assertGone("password&#x3d;hunter2hunter2", "hunter2hunter2")
        self.assertGone(r"pass\u0077ord=hunter2hunter2", "hunter2hunter2")
        self.assertGone(r"pass\x77ord=hunter2hunter2", "hunter2hunter2")

    def test_lowercase_iban(self):
        self.assertGone("iban de89370400440532013000 end",
                        "de89370400440532013000")
        self.assertGone("de89 3704 0044 0532 0130 00 end",
                        "de89 3704 0044 0532 0130 00")
        # Bad check digits still kept, either case.
        self.assertKept("iban de89370400440532013001 end")

    def test_ansible_vault(self):
        blob = ('$AN' 'SIBLE_VAULT;1.1;AES256\n') + "a1b2c3d4" * 20
        self.assertGone(blob, "a1b2c3d4" * 20)


if __name__ == "__main__":
    unittest.main()
