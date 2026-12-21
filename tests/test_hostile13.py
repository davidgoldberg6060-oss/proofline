"""Battery v13 (reserve): encoded layers (base64/urlsafe/hex/double/
URL-encoded/MIME-wrapped labelled secrets), unicode smuggling
(zero-width, homoglyph, fullwidth, combining, bidi, NBSP), log
formats (syslog/apache/nginx/logfmt/CEF/GELF), credential URIs,
CLI credential forms, international PII (phones, MACs, lat/lon,
IPv6), receipt forgery mutations, provider token shapes built by
string concatenation so fixtures stay scanner-clean, expanded
false-positive prose, and performance traps. Each generated case
is its own unittest method."""
import base64
import binascii
import copy
import time
import unittest
import urllib.parse

from proofline import redact, verify

LABELS = ['password', 'db_password', 'api_key', 'access_token',
          'client_secret', 'auth_code', 'session_secret',
          'master_key', 'refresh_token', 'private_key',
          'webhook_secret', 'signing_key', 'encryption_key',
          'dbPassword', 'api-key', 'auth-token', 'passwd',
          'passphrase', 'otp', 'salt']
VALS = ['Zx9Qw8Er7Ty6', 'Mn7Bv6Cx5Zq1', 'K9m2Q7x4R8p3']


class Battery13(unittest.TestCase):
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

# A: encoded layers of labelled secrets (20 labels x 6 encodings
# x 3 values = 360). The whole encoded blob must go.
def _encodings(plain):
    b64 = base64.b64encode(plain.encode()).decode()
    return [b64,
            base64.urlsafe_b64encode(plain.encode()).decode(),
            binascii.hexlify(plain.encode()).decode(),
            base64.b64encode(b64.encode()).decode(),
            urllib.parse.quote(plain, safe=''),
            '\n'.join(b64[i:i + 16] for i in range(0, len(b64), 16))]


for _li, _label in enumerate(LABELS):
    for _vi, _val in enumerate(VALS):
        for _ei, _blob in enumerate(_encodings(f"{_label}={_val}")):
            setattr(Battery13, f"test_enc{_li}_{_vi}_{_ei}",
                    _gone(f"data: {_blob} end", _blob.split('\n')[0]))
            _n += 1

# B: unicode smuggling in the label (10 transforms x 20 labels
# x 2 values = 400).
def _smuggles(label):
    return [label[:4] + '\u200b' + label[4:],          # zero-width
            label.replace('a', '\u0430', 1),           # Cyrillic a
            label.replace('e', '\u0435', 1),           # Cyrillic e
            label.replace('o', '\u043e', 1),           # Cyrillic o
            ''.join(chr(ord(c) + 0xfee0) if 'a' <= c <= 'z'
                    else c for c in label),            # fullwidth
            label[:2] + '\u0301' + label[2:],          # combining
            label.upper(),
            label.replace('_', '\u00a0'),              # NBSP sep
            label.replace('_', '-'),
            label.replace('_', '.')]


for _li, _label in enumerate(LABELS):
    for _ti, _sm in enumerate(_smuggles(_label)):
        for _vi, _val in enumerate(VALS[:2]):
            setattr(Battery13, f"test_uni{_li}_{_ti}_{_vi}",
                    _gone(f"{_sm}={_val} status=200", _val))
            _n += 1
# Bidi / zero-width inside the value itself.
for _vi, _val in enumerate(VALS):
    for _ci, _ch in enumerate(['\u202e', '\u200b', '\ufeff']):
        setattr(Battery13, f"test_bidi{_vi}_{_ci}",
                _gone(f"password={_ch}{_val} end", _val))
        _n += 1

# C: log formats (12 formats x 20 labels x 3 values = 720).
_LOGFMT = [
    lambda l, v: f"<134>Dec 20 23:00:01 host app[123]: {l}={v}",
    lambda l, v: f'127.0.0.1 - bob [20/Dec/2026:23:00:01 +0000] '
                 f'"GET /cb?{l}={v} HTTP/1.1" 200 123',
    lambda l, v: f'{{"time":"2026","{l}":"{v}"}}',
    lambda l, v: f'level=info msg="login" {l}={v} user=bob',
    lambda l, v: f"CEF:0|Vendor|App|1|100|Login|5|duser=bob {l}={v}",
    lambda l, v: f'{{"version":"1.1","host":"h","_{l}":"{v}"}}',
    lambda l, v: f"2026-12-20T23:00:01Z INFO svc {l}={v} ok",
    lambda l, v: f"[20/Dec/2026 23:00:01] {l}: {v}",
    lambda l, v: f"app: {l}={v}; user=bob; ip=10.0.0.1",
    lambda l, v: f'{{"outer":{{"inner":{{"{l}":"{v}"}}}}}}',
    lambda l, v: f"<{l}><![CDATA[{v}]]></{l}>",
    lambda l, v: f"{l} = {{ value = \"{v}\" }}",
]
for _fi, _fmt in enumerate(_LOGFMT):
    for _li, _label in enumerate(LABELS):
        for _vi, _val in enumerate(VALS):
            setattr(Battery13, f"test_log{_fi}_{_li}_{_vi}",
                    _gone(_fmt(_label, _val), _val))
            _n += 1

# D: credential URIs (10 schemes x 30 values = 300).
_SCHEMES = ['postgres', 'mysql', 'mongodb+srv', 'amqp', 'redis',
            'ftp', 'ssh', 'https', 'ldap', 'mssql']
for _si, _scheme in enumerate(_SCHEMES):
    for _i in range(30):
        _val = f"Pw{_i}Zx9Qw8Er"
        setattr(Battery13, f"test_uri{_si}_{_i}",
                _gone(f"{_scheme}://bob:{_val}@db.example.net/app",
                      _val))
        _n += 1

# E: CLI credential forms (10 forms x 20 labels x 2 values = 400).
_CLI = [
    lambda l, v: f"{l.upper()}={v} ./run.sh",
    lambda l, v: f"docker run -e {l.upper()}={v} image",
    lambda l, v: f"kubectl create secret x --from-literal={l}={v}",
    lambda l, v: f"helm install x --set db.{l}={v}",
    lambda l, v: f'terraform apply -var="{l}={v}"',
    lambda l, v: f"ansible-playbook -e {l}={v} site.yml",
    lambda l, v: f"app --{l.replace('_', '-')}={v} --verbose",
    lambda l, v: f"app --{l.replace('_', '-')} {v} --verbose",
    lambda l, v: f"export {l.upper()}='{v}'",
    lambda l, v: f"sudo {l.upper()}={v} systemctl restart app",
]
for _fi, _fmt in enumerate(_CLI):
    for _li, _label in enumerate(LABELS):
        for _vi, _val in enumerate(VALS[:2]):
            setattr(Battery13, f"test_cli{_fi}_{_li}_{_vi}",
                    _gone(_fmt(_label, _val), _val))
            _n += 1

# F: international PII.
# Phones: +CC two-group and three-group forms.
for _ci, _cc in enumerate(['91', '61', '44', '49', '81', '55',
                           '234', '254', '63', '62']):
    for _i in range(10):
        _ph = f"+{_cc} 98765 432{_i:02d}" if _i < 5 else \
            f"+{_cc} 20 7946 09{_i:02d}"
        setattr(Battery13, f"test_intlphone{_ci}_{_i}",
                _gone(f"call {_ph} now", _ph))
        _n += 1
# MAC addresses, colon and hyphen.
for _i in range(60):
    _mac = ':'.join(f"{(_i * 37 + j * 11) % 256:02X}"
                    for j in range(6))
    _fmt = _mac if _i % 2 == 0 else _mac.replace(':', '-')
    # MACs are normal log identifiers (batteries 3/4 corpus), kept.
    setattr(Battery13, f"test_mac_kept{_i}",
            _kept(f"device {_fmt} seen link up"))
    _n += 1
# Labelled lat/lon pairs, both orders and label spellings.
for _i in range(60):
    _lat = f"{20 + _i % 40}.{_i:03d}5"
    _lon = f"-{70 + _i % 30}.{_i:03d}8"
    _forms = [f"lat: {_lat}, lon: {_lon}",
              f"latitude={_lat}; longitude={_lon}",
              f"lon: {_lon}, lat: {_lat}",
              f"lng={_lon}, latitude={_lat}"]
    _t = _forms[_i % 4]
    setattr(Battery13, f"test_coords{_i}", _gone(_t, _lat))
    _n += 1
# IPv6 variants.
for _i in range(60):
    _ip = f"2001:db8:{_i:x}::8a2e:370:{_i:04x}"
    setattr(Battery13, f"test_ipv6_{_i}",
            _gone(f"src {_ip} dst", _ip))
    _n += 1

# G: receipt forgery mutations (20 base logs x 17 mutations = 340).
def _mutations(receipt, out):
    def m(fn):
        c = copy.deepcopy(receipt)
        fn(c)
        return c
    return [
        m(lambda c: c.__setitem__('count', c['count'] + 1)),
        m(lambda c: c.__setitem__('count', 0)),
        m(lambda c: c.__setitem__('head', '0' * 64)),
        m(lambda c: c.__setitem__('version', 99)),
        m(lambda c: c.__setitem__('tool', 'other')),
        m(lambda c: c.__setitem__('extra', 1)),
        m(lambda c: c.__setitem__('input_sha256', '0' * 64)),
        m(lambda c: c.__setitem__('output_sha256', '0' * 64)),
        m(lambda c: c.__setitem__('placeholder_tag', 'REDACTED9')),
        m(lambda c: c['entries'][0].__setitem__('type', 'email')),
        m(lambda c: c['entries'][0].__setitem__('line', 99)),
        m(lambda c: c['entries'][0].__setitem__('col', 99)),
        m(lambda c: c['entries'][0].__setitem__('len', 1)),
        m(lambda c: c['entries'][0].__setitem__('i', 7)),
        m(lambda c: c['entries'][0].__setitem__(
            'value_sha256', '0' * 64)),
        m(lambda c: c['entries'][0].__setitem__('chain', '0' * 64)),
        m(lambda c: c.__setitem__('entries', c['entries'][:-1])),
    ]


def _forgery(out, receipt):
    def test(self):
        ok, _ = verify(out, receipt)
        self.assertFalse(ok)
    return test


for _bi in range(20):
    _out, _receipt = redact(
        f"password=Zx9Qw8Er{_bi} email bob{_bi}@example.com "
        f"status=200")
    for _mi, _mut in enumerate(_mutations(_receipt, _out)):
        setattr(Battery13, f"test_forge{_bi}_{_mi}",
                _forgery(_out, _mut))
        _n += 1

# H: provider token shapes, prefixes concatenated so the fixture
# source stays scanner-clean (20 shapes x 20 bodies = 400).
_SHAPES = [
    lambda b: 'gh' + 'p_' + b * 3,
    lambda b: 'github' + '_pat_' + b * 2,
    lambda b: 'xox' + 'b-' + b + '-' + b,
    lambda b: 'sk' + '_live_' + b * 2,
    lambda b: 'wh' + 'sec_' + b * 2,
    lambda b: 'AI' + 'za' + b * 3,
    lambda b: 'np' + 'm_' + b * 3,
    lambda b: 'sk-' + 'ant-' + b * 2,
    lambda b: 'gl' + 'pat-' + b * 2,
    lambda b: 'hf' + '_' + b * 2,
    lambda b: 'dop' + '_v1_' + 'a1b2c3d4' * 8,
    lambda b: 'ya' + '29.' + b * 2,
    lambda b: 'GO' + 'CSPX-' + b * 2,
    lambda b: 'sq0' + 'atp-' + b * 2,
    lambda b: 'AK' + 'IA' + 'IOSFODNN7EXAMPLE'[:16],
    lambda b: 'ey' + 'JhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.' + b * 2,
    lambda b: 'xai' + '-' + b * 3,
    lambda b: 'gsk' + '_' + b * 3,
    lambda b: 're' + '_' + 'Ab1' + b * 2,
    lambda b: 'pypi' + '-' + b * 2,
]
for _si, _shape in enumerate(_SHAPES):
    for _i in range(20):
        _tok = _shape(f"Zx9Qw8Er{_i:02d}Ty")
        setattr(Battery13, f"test_provider{_si}_{_i}",
                _gone(f"token {_tok} end", _tok))
        _n += 1

# I: false-positive prose / metadata stays byte-identical.
_KEPT = (
    [f"the secret ingredient is {w}" for w in
     ['love', 'patience', 'timing', 'balance', 'focus']] +
    [f"session: {w}" for w in
     ['authenticated', 'active', 'expired', 'pending']] +
    [f"{m}={v}" for m in
     ['token_count', 'password_policy', 'auth_method', 'secret_name',
      'public_key', 'public_token', 'monkey', 'keyboard', 'author',
      'secretary', 'compass', 'password_hint', 'token_type',
      'key_name', 'auth_provider']
     for v in ['42', 'strong', 'oauth', 'prod', 'abc123XYZ789']] +
    [f"normal log line status={200 + i} path=/home req=550e8400-"
     f"e29b-41d4-a716-4466554400{i:02d}" for i in range(50)] +
    [f"version 1.{i}.0 released, build {1000 + i} ok"
     for i in range(50)] +
    [f"meeting at {i % 12 + 1}:30, room {100 + i}" for i in range(50)])
for _ki, _t in enumerate(_KEPT):
    setattr(Battery13, f"test_kept{_ki}", _kept(_t))
    _n += 1

# J: performance traps must finish fast, never hang.
_TRAPS = [
    ('begin_flood', '-----BEGIN PRIVATE KEY-----\n' * 2000),
    ('long_value', 'password=' + 'A' * 500000),
    ('many_labels', 'password=x ' * 20000),
    ('b64_blob', 'A' * 1000000),
    ('nested_json', '{"a":' * 5000 + '1' + '}' * 5000),
    ('many_emails', 'bob@example.com ' * 20000),
    ('colon_flood', ':'.join(['abcd'] * 50000)),
    ('mac_flood', 'aa:bb:' * 30000),
    ('digit_flood', '1' * 500000),
    ('query_flood', 'https://x.com/?' + 'a=b&' * 50000),
]
for _name, _text in _TRAPS:
    def _trap(text=_text):
        def test(self):
            start = time.time()
            redact(text)
            self.assertLess(time.time() - start, 10)
        return test
    setattr(Battery13, f"test_perf_{_name}", _trap())
    _n += 1

if __name__ == '__main__':
    unittest.main()
