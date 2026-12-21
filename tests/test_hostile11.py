"""Battery v11 (reserve): format x label x value matrix (URL query/
fragment, headers, JSON nested/array, env, connection strings, CLI
flags, XML attr/elem, YAML/TOML/INI, Docker ENV, k8s, bracket labels,
encoded separators, base64/hex labelled, cookies, curl headers),
multi-word passphrase tails after is/colon for any secret label,
ambiguous labels (refresh/access/sid/csrf/...) with secret-looking
vs prose values, leet/digit-suffixed password labels, homoglyph/
fullwidth/zero-width labels, and false-positive prose corpus.
Each generated case is its own unittest method; secret cases assert
the secret is gone, the receipt verifies, and re-redaction is
idempotent. Fixture values are generic synthetic shapes."""
import base64
import binascii
import unittest

from proofline import redact, verify

LABELS = ['password', 'db_password', 'api_key', 'access_token',
          'client_secret', 'auth_code', 'session_secret', 'master_key',
          'refresh_token', 'private_key', 'webhook_secret',
          'signing_key', 'encryption_key', 'dbPassword', 'DbPassword',
          'db-password', 'db.password', 'DB_PASSWORD', 'api-key',
          'auth-token']
VALS = ['Zx9Qw8Er7Ty2', 'abc123XYZ789', 'p@ssw0rd!2026']

FORMATS = [
    lambda l, v: f"https://x.com/cb?{l}={v}&next=/home",
    lambda l, v: f"https://x.com/cb#{l}={v}",
    lambda l, v: f"{l}: {v}",
    lambda l, v: f'{{"outer":{{"{l}":"{v}"}}}}',
    lambda l, v: f'{{"{l}s":["{v}"]}}',
    lambda l, v: f"export {l.upper()}={v}",
    lambda l, v: f"Server=db;{l}={v};Database=app",
    lambda l, v: f"app --{l.replace('_', '-')}={v} run",
    lambda l, v: f"app --{l.replace('_', '-')} {v} run",
    lambda l, v: f'<config {l}="{v}"/>',
    lambda l, v: f"<{l}>{v}</{l}>",
    lambda l, v: f"database:\n  {l}: {v}\n",
    lambda l, v: f'[db]\n{l} = "{v}"',
    lambda l, v: f"[db]\n{l}={v}",
    lambda l, v: f"ENV {l.upper()} {v}",
    lambda l, v: f"kubectl create secret x --from-literal={l}={v}",
    lambda l, v: f"[{l}] {v}",
    lambda l, v: f"({l}) {v}",
    lambda l, v: f"{l} is {v}",
    lambda l, v: f"{l}={v} status=200",
    lambda l, v: f'"{l}": "{v}",',
    lambda l, v: f"'{l}': '{v}'",
    lambda l, v: f"{l}%3D{v}",
    lambda l, v: f"{l}%253D{v}",
    lambda l, v: "data: " + base64.b64encode(
        f"{l}={v}".encode()).decode(),
    lambda l, v: "data: " + binascii.hexlify(
        f"{l}={v}".encode()).decode(),
    lambda l, v: f"X-{l.replace('_', '-').title()}: {v}",
    lambda l, v: f"postgres://bob:{v}@db/app # {l}",
    lambda l, v: f'{l} = "{v}" # rotate',
    lambda l, v: f"- name: {l.upper()}\n  value: {v}",
    lambda l, v: f'variable "{l}" {{ default = "{v}" }}',
    lambda l, v: f"{l}: &anchor {v}",
    lambda l, v: f"{l}: |\n  {v}\n",
    lambda l, v: f'{l} = """{v}"""',
    lambda l, v: f"Cookie: {l}={v}; theme=dark",
    lambda l, v: f"{l}={v}; Path=/; HttpOnly",
    lambda l, v: f"curl -H '{l}: {v}' https://x.com",
    lambda l, v: f"{l}\t{v}",
    lambda l, v: f"{l}\n{v}",
    lambda l, v: f"  {l}   =   {v}  ",
]


class Battery11(unittest.TestCase):
    def assertGone(self, text, secret):
        out, receipt = redact(text)
        self.assertNotIn(secret, out, text)
        ok, reason = verify(out, receipt)
        self.assertTrue(ok, reason)
        out2, _ = redact(out)
        self.assertEqual(out2, out, text)

    def assertKept(self, text):
        out, receipt = redact(text)
        self.assertEqual(out, text)
        self.assertEqual(receipt["count"], 0)


def _gone(text, secret):
    def test(self):
        self.assertGone(text, secret)
    return test


def _kept(text):
    def test(self):
        self.assertKept(text)
    return test


_n = 0
for _fi, _fmt in enumerate(FORMATS):
    for _li, _label in enumerate(LABELS):
        for _vi, _val in enumerate(VALS):
            setattr(Battery11, f"test_fmt{_fi}_label{_li}_val{_vi}",
                    _gone(_fmt(_label, _val), _val))
            _n += 1

# Multi-word passphrase tail after is/colon, any secret label.
_MW_LABELS = ['password', 'token', 'secret', 'api_key', 'db_password',
              'auth_code', 'session_secret', 'master_key',
              'client_secret', 'access_token']
_PHRASES = ['correct horse battery staple', 'alpha beta gamma delta',
            'purple monkey dishwasher runs', 'quiet river stone bridge',
            'velvet thunder rolling hills']
for _li, _label in enumerate(_MW_LABELS):
    for _pi, _phrase in enumerate(_PHRASES):
        for _si, _sep in enumerate([' is ', ': ']):
            setattr(Battery11, f"test_multiword{_li}_{_pi}_{_si}",
                    _gone(f"{_label}{_sep}{_phrase}",
                          _phrase.split()[1]))
            _n += 1

# Ambiguous labels: secret-looking values gone, prose values kept.
_AMB = ['refresh', 'access', 'sid', 'csrf', 'private', 'signing',
        'encryption', 'client_id', 'signature']
for _li, _label in enumerate(_AMB):
    for _vi, _val in enumerate(['Zx9Qw8Er7Ty2', 'abc123XYZ789',
                                'QwErTy123456']):
        setattr(Battery11, f"test_amb_gone{_li}_{_vi}",
                _gone(f"{_label}={_val}", _val))
        _n += 1
    for _vi, _val in enumerate(['30', 'true', 'granted', 'pending',
                                'enabled', 'oauth', '3600', 'public',
                                'readonly']):
        setattr(Battery11, f"test_amb_kept{_li}_{_vi}",
                _kept(f"{_label}={_val}"))
        _n += 1

# Leet / digit-suffixed password labels, homoglyph labels.
for _li, _label in enumerate(['passw0rd', 'p@ssword', 'p@ssw0rd',
                              'password1', 'password123', 'passwd2',
                              'p\u0430ssword', '\uff50\uff41\uff53\uff53'
                              '\uff57\uff4f\uff52\uff44',
                              'pass\u200bword', 'pass\u00adword']):
    for _vi, _val in enumerate(VALS):
        setattr(Battery11, f"test_leet_homo{_li}_{_vi}",
                _gone(f"{_label}={_val}", _val))
        _n += 1

# Bare-label space form: long plain passphrase word gone.
for _li, _label in enumerate(['password', 'secret', 'token',
                              'passphrase']):
    for _vi, _val in enumerate(['correcthorsebattery',
                                'purplemonkeydishwasher',
                                'quietriverstonebridge']):
        setattr(Battery11, f"test_bare_space{_li}_{_vi}",
                _gone(f"{_label} {_val} status=200", _val))
        _n += 1

# False-positive prose corpus stays byte-identical.
_KEPT = [
    "the secret ingredient is love",
    "Secret: the meeting is at noon today",
    "session: authenticated",
    "password is required for login",
    "secret recipe for grandma cookies",
    "password manager for teams",
    "token count is forty two",
    "refresh=30",
    "access=granted",
    "monkey=banana123",
    "keyboard=us_layout",
    "author=Jane Smith",
    "public_key=Zx9Qw8Er7Ty2",
    "secret_name=mysecret",
    "password_policy=strong",
    "auth_method=oauth",
    "cookie: chocolate chip recipe",
    "Bearer instruments are traded",
    "secretary=Jane Smith",
    "compass=northwest123",
    "token_count=42",
    "password_hint=fluffy",
    "secret_question=mother",
    "passwd_file=/etc/shadow",
    "token_file=/tmp/tok",
]
for _ki, _text in enumerate(_KEPT):
    setattr(Battery11, f"test_kept{_ki}", _kept(_text))
    _n += 1

BATTERY11_COUNT = _n

if __name__ == "__main__":
    unittest.main()
