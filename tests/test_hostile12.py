"""Battery v12 (reserve): expanded generated matrices pushing the
suite past 10,000 cases. 40 config/log formats x 20 secret labels x
4 fresh value shapes; 40 secret labels x 6 separators x 4 values in
timestamped log lines; PII variants (email/card/SSN/phone/IPv4/DOB/
IBAN); false-positive metadata/prose/normal-log corpora; receipt
tamper mutations across 12 base logs; multi-secret lines. Each
generated case is its own unittest method; secret/PII cases assert
the value is gone, the receipt verifies, and re-redaction is
idempotent. Fixture values are generic synthetic shapes."""
import base64
import binascii
import copy
import unittest

from proofline import redact, verify

LABELS20 = ['password', 'db_password', 'api_key', 'access_token',
            'client_secret', 'auth_code', 'session_secret',
            'master_key', 'refresh_token', 'private_key',
            'webhook_secret', 'signing_key', 'encryption_key',
            'dbPassword', 'DbPassword', 'db-password', 'db.password',
            'DB_PASSWORD', 'api-key', 'auth-token']
VALS4 = ['Mn7Bv6Cx5Zq1', 'K9m2Q7x4R8p3', 'a1B2c3D4e5F6',
         'zz99YY88xx77']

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


class Battery12(unittest.TestCase):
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

# A: format x label x fresh value matrix (3,200).
for _fi, _fmt in enumerate(FORMATS):
    for _li, _label in enumerate(LABELS20):
        for _vi, _val in enumerate(VALS4):
            setattr(Battery12, f"test_fmt{_fi}_label{_li}_val{_vi}",
                    _gone(_fmt(_label, _val), _val))
            _n += 1

# B: 40 labels x 6 separators x 4 values, timestamped log (960).
_LABELS40 = ['password', 'passwd', 'passphrase', 'secret', 'api_key',
             'apikey', 'access_token', 'auth_token', 'refresh_token',
             'id_token', 'client_secret', 'private_key',
             'session_secret', 'db_password', 'master_key',
             'encryption_key', 'signing_key', 'webhook_secret',
             'bearer_token', 'credential', 'credentials', 'otp',
             'totp', 'mfa_code', 'auth_code', 'secret_key',
             'shared_secret', 'jwt_secret', 'cookie_secret', 'salt',
             'consumer_secret', 'oauth_token', 'account_key', 'psk',
             'preshared_key', 'sshpass', 'pwd', 'dbPassword',
             'apiKey', 'accessToken']
_SEPS = ['=', ' = ', ': ', ':', ' is ', '="']
for _li, _label in enumerate(_LABELS40):
    for _si, _sep in enumerate(_SEPS):
        for _vi, _val in enumerate(VALS4):
            _close = '"' if _sep.endswith('"') else ''
            setattr(Battery12, f"test_label{_li}_sep{_si}_val{_vi}",
                    _gone(f"2026-12-20 INFO svc {_label}{_sep}{_val}"
                          f"{_close} status=200", _val))
            _n += 1

# C: PII variants (346).
for _ui, _user in enumerate(['bob', 'alice.smith', 'user+tag',
                             'a_b-c', 'first.last99']):
    for _di, _dom in enumerate(['example.com', 'mail.example.co.uk',
                                'corp.io', 'x.org', 'sub.domain.net']):
        for _ci, _ctx in enumerate(['contact {} ok', 'from: {}',
                                    'user={} login', 'to {} sent']):
            _e = f"{_user}@{_dom}"
            setattr(Battery12, f"test_email{_ui}_{_di}_{_ci}",
                    _gone(_ctx.format(_e), _e))
            _n += 1


def _luhn_digit(s):
    total = 0
    for i, ch in enumerate(reversed(s)):
        d = int(ch)
        if i % 2 == 0:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return str((10 - total % 10) % 10)


for _i in range(25):
    _base = ('41111111111111' + f"{_i:02d}")[:15]
    _num = _base + _luhn_digit(_base)
    for _fi, _fmt in enumerate([
            _num,
            ' '.join(_num[j:j + 4] for j in range(0, 16, 4)),
            '-'.join(_num[j:j + 4] for j in range(0, 16, 4))]):
        setattr(Battery12, f"test_card{_i}_{_fi}",
                _gone(f"card {_fmt} end", _fmt))
        _n += 1
for _i in range(40):
    _ssn = f"{100 + _i}-45-6789"
    setattr(Battery12, f"test_ssn{_i}", _gone(f"ssn {_ssn} end", _ssn))
    _n += 1
    _ph = f"415-555-01{_i:02d}"
    setattr(Battery12, f"test_phone{_i}",
            _gone(f"call {_ph} now", _ph))
    _n += 1
    _ip = f"192.168.{_i}.50"
    setattr(Battery12, f"test_ipv4_{_i}",
            _gone(f"src {_ip} dst", _ip))
    _n += 1
for _yi, _y in enumerate(range(1950, 2010, 5)):
    for _mi, _m in enumerate([1, 6, 12]):
        _d = f"{_y}-{_m:02d}-15"
        setattr(Battery12, f"test_dob{_yi}_{_mi}",
                _gone(f"dob: {_d} end", _d))
        _n += 1
_IBANS = ['DE89 3704 0044 0532 0130 00', 'GB29 NWBK 6016 1331 9268 19',
          'FR14 2004 1010 0505 0001 3M02 606',
          'CH93 0076 2011 6238 5295 7',
          'ES91 2100 0418 4502 0005 1332']
for _ii, _iban in enumerate(_IBANS):
    for _ci, _ctx in enumerate(['iban {} end', 'IBAN: {}',
                                'pay {} now']):
        _v = _iban.replace(' ', '') if _ci == 2 else _iban
        setattr(Battery12, f"test_iban{_ii}_{_ci}",
                _gone(_ctx.format(_v), _v.split()[0]))
        _n += 1

# D: false positives kept byte-identical (316).
_META = ['token_count', 'password_policy', 'auth_method',
         'secret_name', 'public_key', 'public_token', 'monkey',
         'keyboard', 'author', 'secretary', 'compass',
         'password_hint', 'secret_question', 'passwd_file',
         'token_file', 'key_name', 'token_type', 'auth_provider',
         'password_length']
_META_VALS = ['42', 'strong', 'oauth', 'prod', 'abc123XYZ789',
              'banana123', 'us_layout', 'Jane', 'northwest', 'fluffy']
for _mi, _m in enumerate(_META):
    for _vi, _v in enumerate(_META_VALS):
        setattr(Battery12, f"test_meta_kept{_mi}_{_vi}",
                _kept(f"{_m}={_v}"))
        _n += 1
_PROSE = ([f"the secret ingredient is {w}" for w in
           ['love', 'patience', 'kindness', 'practice', 'timing',
            'balance', 'courage', 'honesty', 'focus', 'rest']] +
          [f"session: {w}" for w in
           ['authenticated', 'active', 'expired', 'pending',
            'anonymous', 'verified', 'locked', 'open']] +
          [f"cookie: {w} recipe" for w in
           ['chocolate', 'oatmeal', 'ginger', 'sugar', 'peanut',
            'almond', 'vanilla', 'lemon']])
for _pi, _t in enumerate(_PROSE):
    setattr(Battery12, f"test_prose_kept{_pi}", _kept(_t))
    _n += 1
for _si, _status in enumerate(['200', '201', '301', '404', '500']):
    for _pi, _path in enumerate(['/home', '/api/users', '/health',
                                 '/static/app.js', '/login']):
        for _mi, _meth in enumerate(['GET', 'POST', 'PUT', 'DELETE']):
            setattr(Battery12, f"test_normal{_si}_{_pi}_{_mi}",
                    _kept(f"2026-12-20 INFO {_meth} {_path} "
                          f"status={_status} ms=12"))
            _n += 1

# E: receipt tamper mutations, 12 bases x 19 mutations (228).
_BASES = [f"password={VALS4[i % 4]} email user{i}@example.com "
          f"status=200" for i in range(12)]


def _tamper(base, kind):
    def test(self):
        out, receipt = redact(base)
        r = copy.deepcopy(receipt)
        if kind.startswith('top:'):
            k = kind[4:]
            r[k] = 'tampered' if isinstance(r[k], str) else 999
        elif kind.startswith('entry:'):
            k = kind[6:]
            v = r['entries'][0][k]
            r['entries'][0][k] = 'tampered' if isinstance(v, str) else 999
        elif kind == 'drop_entry':
            r['entries'] = r['entries'][1:]
        elif kind == 'extra_key':
            r['extra'] = 'x'
        elif kind == 'extra_entry_key':
            r['entries'][0]['extra'] = 'x'
        ok, _reason = verify(out, r)
        self.assertFalse(ok, kind)
    return test


_MUTATIONS = (['top:tool', 'top:version', 'top:count',
               'top:placeholder_tag', 'top:input_sha256',
               'top:output_sha256', 'top:entries', 'top:head'] +
              ['entry:i', 'entry:type', 'entry:line', 'entry:col',
               'entry:len', 'entry:value_sha256', 'entry:prev',
               'entry:chain'] +
              ['drop_entry', 'extra_key', 'extra_entry_key'])
for _bi, _base in enumerate(_BASES):
    for _mi, _kind in enumerate(_MUTATIONS):
        setattr(Battery12, f"test_tamper{_bi}_{_mi}",
                _tamper(_base, _kind))
        _n += 1

# F: multi-secret lines, both values gone (200).
for _ai, _la in enumerate(LABELS20):
    for _bi, _lb in enumerate(['password', 'api_key', 'secret',
                               'auth_code', 'master_key', 'token',
                               'client_secret', 'session_secret',
                               'db_password', 'access_token']):
        _va, _vb = VALS4[_ai % 4], VALS4[(_bi + 1) % 4]

        def _multi(self, la=_la, lb=_lb, va=_va, vb=_vb):
            text = f"{la}={va} {lb}={vb} status=200"
            out, receipt = redact(text)
            self.assertNotIn(va, out, text)
            self.assertNotIn(vb, out, text)
            ok, reason = verify(out, receipt)
            self.assertTrue(ok, reason)
            out2, _ = redact(out)
            self.assertEqual(out2, out, text)

        setattr(Battery12, f"test_multi{_ai}_{_bi}", _multi)
        _n += 1

BATTERY12_COUNT = _n

if __name__ == "__main__":
    unittest.main()
