"""Battery v10: generic secret-label matrix (Dec 20 night).

The 177-test suite only knew exact key names; a probe matrix showed
labels like db_password / session_secret / auth_code / masterKey /
"api key" leaking under most separators. This battery generates one
unittest method per case from meaningful matrices:

  A. secret label x separator x value shape   (secret gone, receipt
     verifies, re-redaction is byte-identical)
  B. config/log format x secret label         (JSON, YAML, XML, CLI,
     k8s, Terraform, connection strings, ...)
  C. PII variants                             (email/SSN/card/IBAN/
     phone/DOB/labelled-ID/address/name/coords/IP)
  D. false-positive corpus                    (metadata labels,
     lookalike words, public keys, prose, normal logs -- byte-identical)
  E. receipt tamper variants                  (every field mutated)
  F. multi-secret lines                       (pairs, count + verify)

All values are synthetic and generic-shaped (no provider prefixes),
so push-protection scanners do not false-positive on fixtures.
"""
import copy
import unittest

from proofline import redact, verify


def _check_gone(case, text, secret):
    out, receipt = redact(text)
    case.assertNotIn(secret, out, text)
    ok, reason = verify(out, receipt)
    case.assertTrue(ok, reason)
    again, receipt2 = redact(out)
    case.assertEqual(again, out, "re-redaction must be idempotent")
    case.assertEqual(receipt2["count"], 0)


def _check_kept(case, text):
    out, receipt = redact(text)
    case.assertEqual(out, text)
    case.assertEqual(receipt["count"], 0)


class Battery10HandWritten(unittest.TestCase):
    def test_task_examples(self):
        for text, secret in (
                ("master_key=Zx9Qw8Er7Ty6", "Zx9Qw8Er7Ty6"),
                ("session_secret is Zx9Qw8Er7", "Zx9Qw8Er7"),
                ("db_password is Zx9Qw8Er7", "Zx9Qw8Er7"),
                ("token is Zx9Qw8Er7", "Zx9Qw8Er7"),
                ("auth_code=123456", "123456"),
                ("salt=Zx9Qw8Er7", "Zx9Qw8Er7"),
                ("totp=123456", "123456"),
                ("jwt=Zx9Qw8Er7Ty6Ui5", "Zx9Qw8Er7Ty6Ui5")):
            _check_gone(self, text, secret)

    def test_lookalikes_and_metadata_kept(self):
        for text in ("monkey=banana123", "keyboard=us",
                     "author=JaneDoe123", "secretary=JaneDoe123",
                     "compass=north123", "token_count=42",
                     "auth_method=oauth2", "session_timeout=3600",
                     "public_key=abcdef123456",
                     "password_policy=strict123",
                     "secret_name=mysecret123",
                     "status_code=200", "zip_code=30301",
                     "session: authenticated", "token: development",
                     "cookie: chocolate", "credentials: unavailable",
                     "password policy: minimum 12 characters required",
                     "Secret: the meeting is at noon today",
                     "the secret ingredient is love"):
            _check_kept(self, text)

    def test_generic_label_formats(self):
        v = "Zx9Qw8Er7Ty6Ui5"
        for text in (
                f'{{"db_password": "{v}"}}',
                f"<db_password>{v}</db_password>",
                f'deploy --db-password={v}',
                f'deploy --db-password {v}',
                f"- name: DB_PASSWORD\n  value: {v}",
                f"db_password: |\n  {v}\nnext: ok",
                f'{{"db_password": "{v} tail words',
                f"db_password: &pw {v}",
                f"ENV DB_PASSWORD {v}",
                f"Server=db;User Id=bob;Password={v};",
                f"db.password={v}",
                f"masterKey={v}",
                f"api key: {v}",
                f"passwords=[\"{v}\", \"Ty6Ui5Op4As3\"]",
                f"tokens={v}",
                f"db_password\n{v}"):
            _check_gone(self, text, v)
        _check_gone(self, "db_password correcthorsebattery",
                    "correcthorsebattery")
        _check_gone(self, "IBAN ES91 2100 0418 4502 0005 1332 end",
                    "ES91 2100 0418 4502 0005 1332")


# --- A. label x separator x value shape -------------------------------
LABELS = (
    "password passwd passphrase passcode pass pwd secret token api_key "
    "apikey access_token auth_token refresh_token id_token private_key "
    "master_key signing_key encryption_key session_secret client_secret "
    "consumer_secret app_secret shared_secret webhook_secret jwt_secret "
    "cookie_secret credential credentials auth_code otp totp mfa pin "
    "cvv cvc salt seed_phrase mnemonic recovery_code backup_code "
    "security_code verification_code db_password database_password "
    "user_password admin_pass service_account_key ssh_key pgp_key "
    "csrf_token xsrf_token bearer_token session_id session_cookie "
    "bind_password ldap_password smtp_password ftp_password "
    "wifi_password wpa_psk hotspot_password keystore_password "
    "wallet_password ssh_passphrase gpg_passphrase license_key "
    "recovery_key masterKey dbPassword sessionSecret authCode apiKey "
    "clientSecret secretkey accesstoken"
).split()
SEPARATORS = ("=", ": ", " is ", " = ", " : ")
VALUES = (
    "Zx9Qw8Er7Ty6Ui5",          # mixed alphanumeric
    "hunter2x",                 # lower + digit
    "123456",                   # digit code
    "correcthorsebatterystaple9",  # long lower + digit
    "aB3$xY9!qW7",              # symbols
    "9f86d081884c7d65",         # hex-ish
)


def _make_gone(text, secret):
    def test(self):
        _check_gone(self, text, secret)
    return test


def _make_kept(text):
    def test(self):
        _check_kept(self, text)
    return test


class Battery10Generated(unittest.TestCase):
    pass


_n = 0


def _add(fn):
    global _n
    _n += 1
    setattr(Battery10Generated, f"test_{_n:04d}", fn)


for _label in LABELS:
    for _sep in SEPARATORS:
        for _value in VALUES:
            _add(_make_gone(f"{_label}{_sep}{_value}", _value))

# --- B. format x label -------------------------------------------------
_FMT_LABELS = ("db_password", "session_secret", "auth_code",
               "master_key", "api_key", "client_secret", "salt",
               "csrf_token", "wallet_password", "signing_key",
               "otp", "cookie_secret")
_V = "Zx9Qw8Er7Ty6Ui5"
_FORMATS = (
    lambda l, v: f'{{"{l}": "{v}"}}',
    lambda l, v: f"{{'{l}': '{v}'}}",
    lambda l, v: f"{l}: {v}",
    lambda l, v: f'{l}: "{v}"',
    lambda l, v: f"{l.upper()}={v}",
    lambda l, v: f"export {l.upper()}={v}",
    lambda l, v: f"<{l}>{v}</{l}>",
    lambda l, v: f'<user {l}="{v}"/>',
    lambda l, v: f"https://x.io/cb?{l}={v}&next=/home",
    lambda l, v: f"X-{l.replace('_', '-')}: {v}",
    lambda l, v: f"{l.replace('_', ' ')} = {v}",
    lambda l, v: f'{{"{l}": "{v} tail words',
    lambda l, v: f"{l}: |\n  {v}\nnext: ok",
    lambda l, v: f'{l} = """{v}"""',
    lambda l, v: f"{l}: &anchor {v}",
    lambda l, v: f"{l}: !!str {v}",
    lambda l, v: f"- name: {l.upper()}\n  value: {v}",
    lambda l, v: f'variable "{l}" {{ default = "{v}" }}',
    lambda l, v: f"ENV {l.upper()} {v}",
    lambda l, v: f"{l} {v}",
    lambda l, v: f"deploy --{l.replace('_', '-')}={v}",
    lambda l, v: f"deploy --{l.replace('_', '-')} {v}",
    lambda l, v: f"Server=db;User Id=bob;{l}={v};",
    lambda l, v: f"Cookie: {l}={v}; theme=dark",
    lambda l, v: f"[section]\n{l} = {v}",
    lambda l, v: f'{l} = "{v}"',
    lambda l, v: f"{l.replace('_', '.')}={v}",
    lambda l, v: f"{l.upper().replace('_', '-')}: {v}",
    lambda l, v: f"{l}:\n  {v}",
    lambda l, v: f"{l}='{v}'",
    lambda l, v: f"({l}={v})",
    lambda l, v: f"{l}={v}; other=1",
    lambda l, v: f"{l}%3D{v}",
)
for _fmt in _FORMATS:
    for _label in _FMT_LABELS:
        _add(_make_gone(_fmt(_label, _V), _V))

# --- C. PII variants ---------------------------------------------------
for _i in range(20):
    _email = f"user{_i}.test+tag{_i}@example{_i}.com"
    _add(_make_gone(f"contact {_email} today", _email))
for _ssn in ("123-45-6789", "123 45 6789", "123.45.6789",
             "078-05-1120", "219-09-9999"):
    for _pre in ("ssn", "SSN:", "social security number", "id"):
        _add(_make_gone(f"{_pre} {_ssn} end", _ssn))


def _luhn_card(prefix, length=16):
    digits = [int(c) for c in prefix]
    while len(digits) < length - 1:
        digits.append((len(digits) * 7 + 3) % 10)
    total, alt = 0, True
    for d in reversed(digits):
        if alt:
            d = d * 2 - 9 if d * 2 > 9 else d * 2
        total += d
        alt = not alt
    digits.append((10 - total % 10) % 10)
    return "".join(map(str, digits))


for _prefix in ("411111", "550000", "340000", "601111", "353011",
                "675964", "675911", "378282", "371449", "601100"):
    _card = _luhn_card(_prefix, 15 if _prefix.startswith("3") else 16)
    _add(_make_gone(f"card {_card} charged", _card))
    _spaced = " ".join(_card[i:i + 4] for i in range(0, len(_card), 4))
    _add(_make_gone(f"card {_spaced} charged", _spaced))
for _iban in ("DE89370400440532013000", "GB29NWBK60161331926819",
              "FR1420041010050500013M02606", "CH9300762011623852957",
              "NL91ABNA0417164300", "ES9121000418450200051332"):
    _add(_make_gone(f"iban {_iban} end", _iban))
    _grouped = " ".join(_iban[i:i + 4] for i in range(0, len(_iban), 4))
    _add(_make_gone(f"IBAN {_grouped} end", _grouped))
    _dashed = "-".join(_iban[i:i + 4] for i in range(0, len(_iban), 4))
    _add(_make_gone(f"IBAN {_dashed} end", _dashed))
for _i in range(10):
    for _phone in (f"(478) 555-01{_i:02d}", f"478-555-01{_i:02d}",
                   f"+1 478 555 01{_i:02d}", f"478.555.01{_i:02d}"):
        _add(_make_gone(f"call {_phone} now", _phone))
_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug",
           "Sep", "Oct", "Nov", "Dec")
for _mi, _mon in enumerate(_MONTHS):
    _add(_make_gone(f"DOB: {_mi + 1} {_mon} 1990", f"{_mi + 1} {_mon} 1990"))
    _add(_make_gone(f"date of birth: {_mon} {_mi + 1}, 1985",
                    f"{_mon} {_mi + 1}, 1985"))
    _add(_make_gone(f"dob={1990}-{_mi + 1:02d}-15",
                    f"1990-{_mi + 1:02d}-15"))
for _kind in ("passport", "driver license", "medical record",
              "patient id", "member id", "policy number", "mrn"):
    for _sep in (": ", " #", "=", " "):
        _idv = "X1234567"
        _add(_make_gone(f"{_kind}{_sep}{_idv} on file", _idv))
for _i in range(10):
    _addr = f"{100 + _i} Main Street, Springfield"
    _add(_make_gone(f"mailing address: {_addr}", _addr))
    _add(_make_gone(f"home address: {_addr}", _addr))
for _first in ("John", "Jane", "Alex", "Maria", "David", "Sarah"):
    for _last in ("Smith", "Johnson", "Garcia", "Kim", "Patel"):
        _add(_make_gone(f"full name: {_first} {_last}",
                        f"{_first} {_last}"))
for _i in range(10):
    _coord = f"33.85{_i}3, -84.02{_i}8"
    _add(_make_gone(f"coordinates: {_coord}", _coord))
    _ip = f"192.168.{_i}.42"
    _add(_make_gone(f"host {_ip} up", _ip))
    _ip6 = f"2001:db8::{_i + 1}"
    _add(_make_gone(f"host {_ip6} up", _ip6))

# --- D. false-positive corpus ------------------------------------------
_META = ("token_count auth_method password_policy session_timeout "
         "secret_name key_length token_type credential_provider "
         "password_strength secret_question auth_flow token_lifetime "
         "session_age cookie_name key_format password_history "
         "token_scope auth_mode secret_label credential_type").split()
for _label in _META:
    for _value in ("42", "oauth2", "strict", "3600", "rsa", "enabled"):
        _add(_make_kept(f"{_label}={_value}"))
_LOOKALIKES = ("monkey keyboard author secretary compass tokenize "
               "passwordless secretive authenticity pinball saltwater "
               "seedling cookiejar sessional passport_office "
               "status_code error_code zip_code country_code "
               "area_code room_code").split()
for _label in _LOOKALIKES:
    for _value in ("banana123", "us", "north123", "200"):
        _add(_make_kept(f"{_label}={_value}"))
for _label in ("public_key", "publishable_key", "public_token"):
    for _sep in SEPARATORS:
        for _value in VALUES:
            _add(_make_kept(f"{_label}{_sep}{_value}"))
for _line in ("session: authenticated", "session: active",
              "token: development", "token: pending",
              "cookie: chocolate", "cookie: oatmeal",
              "credentials: unavailable", "authorization: negotiate",
              "password policy: minimum 12 characters required",
              "Password: minimum 12 characters required",
              "Secret: the meeting is at noon today",
              "token bucket refill rate is 100 per minute",
              "the secret ingredient is love",
              "password reset email sent to user 42",
              "the token expired yesterday afternoon",
              "enter your pin to continue",
              "cvv field is required at checkout",
              "meeting room code 123456 is on the calendar",
              "seed phrase safety tips for beginners",
              "api_key rejected: see docs for rotation steps"):
    _add(_make_kept(_line))
for _i in range(50):
    _add(_make_kept(
        f"2026-12-18T20:{_i % 60:02d}:00Z INFO worker-{_i % 8} "
        f"job {4800 + _i} done status=200 bytes={5000 + _i * 13} "
        f"latency={20 + _i}ms"))
    _add(_make_kept(
        f"GET /api/v2/items?page={_i + 1}&limit=50 200 {10 + _i}ms"))
    _add(_make_kept(
        f"version v1.{_i % 10}.3 build 20261218 channel stable "
        f"region us-east-1"))

# --- E. receipt tamper variants ----------------------------------------
_BASE_OUT, _BASE_RECEIPT = redact(
    "db_password=Zx9Qw8Er7 session_secret=Ty6Ui5Op4As3 "
    "mail bob@example.com status=200")


def _make_tamper(mutate):
    def test(self):
        receipt = copy.deepcopy(_BASE_RECEIPT)
        mutate(receipt)
        ok, _reason = verify(_BASE_OUT, receipt)
        self.assertFalse(ok)
    return test


for _field in ("count", "input_sha256", "output_sha256", "head",
               "placeholder_tag", "version", "tool"):
    for _bad in (0, 999, "x" * 64, None, True, "REDACTED9"):
        _add(_make_tamper(
            lambda r, f=_field, b=_bad: r.__setitem__(f, b)))
for _idx in range(len(_BASE_RECEIPT["entries"])):
    for _field in ("i", "type", "line", "col", "len",
                   "value_sha256", "prev", "chain"):
        for _bad in (0, 999, "bogus", None):
            if _BASE_RECEIPT["entries"][_idx][_field] == _bad:
                continue  # no-op mutation, not a tamper
            _add(_make_tamper(
                lambda r, i=_idx, f=_field, b=_bad:
                r["entries"][i].__setitem__(f, b)))
_add(_make_tamper(lambda r: r["entries"].pop()))
_add(_make_tamper(lambda r: r["entries"].reverse()))
_add(_make_tamper(lambda r: r.__setitem__("extra", 1)))
_add(_make_tamper(lambda r: r["entries"][0].__setitem__("extra", 1)))

# --- F. multi-secret lines ---------------------------------------------
for _a in LABELS[::6]:
    for _b in LABELS[3::9]:
        _text = f"{_a}=Zx9Qw8Er7Ty6 {_b}: Ty6Ui5Op4As3 status=200"

        def _pair(self, text=_text):
            out, receipt = redact(text)
            self.assertNotIn("Zx9Qw8Er7Ty6", out)
            self.assertNotIn("Ty6Ui5Op4As3", out)
            self.assertGreaterEqual(receipt["count"], 2)
            ok, reason = verify(out, receipt)
            self.assertTrue(ok, reason)
        _add(_pair)


if __name__ == "__main__":
    unittest.main()
