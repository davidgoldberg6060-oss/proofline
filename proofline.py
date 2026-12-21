#!/usr/bin/env python3
"""Proofline — a log redactor that proves what it removed.

Redacts secrets/PII from messy logs and emits a hash-chained receipt:
for every redaction, its type, line, column, and a SHA-256 of the removed
value (never the value). Anyone can verify the chain and confirm the
receipt was not altered after the fact.

Stdlib only. AI assistance disclosed in README.md.
"""
import argparse, base64, binascii, bisect, collections, hashlib, ipaddress, json, os, re, sys

_STRONG_KEYS = (r"aws[_-]?secret[_-]?access[_-]?key|secret[_-]?access[_-]?key|"
                r"api[_-]?key|apikey|access[_-]?token|auth[_-]?token|"
                r"refresh[_-]?token|id[_-]?token|client[_-]?secret|"
                r"private[_-]?key(?:[_-]?id)?|account[_-]?key|"
                r"shared[_-]?access[_-]?signature|encryption[_-]?key|"
                r"signing[_-]?key|master[_-]?key|consumer[_-]?secret|bindpw|"
                r"pre[_-]?shared[_-]?key|presharedkey|psk|"
                r"oauth[_-]?(?:token|signature|consumer[_-]?secret)|"
                r"password|passwd|passphrase|secret|pwd|sshpass")
_GENERIC_KEYS = r"token|session(?:[_-]?id)?|cookie|authorization|credentials?"
# Value: double-quoted (escapes honoured, spaces kept), single-quoted
# (may span lines), or bare token. Groups v1/v2/v3; first hit wins.
_VALUE = r"""(?:"(?P<v1>(?:\\.|[^"\\]){4,})"|'(?P<v2>[^']{4,})'|["']?(?P<v3>[^\s"',;}\]]{4,}))"""

# Generic secret label (battery v10): any label whose segments name a
# secret -- db_password, session_secret, auth_code, masterKey,
# "api key", clientsecret -- not just the exact keys above. The regex
# only requires a keyword substring; _secret_label() then validates
# segment boundaries, so monkey/keyboard/author/secretary/compass and
# metadata labels (token_count, auth_method, password_policy,
# public_key) stay untouched.
_LABEL_KW = (r"password|passwd|passphrase|passcode|secret|token|"
             r"credential|api[_-]?key|private[_-]?key|master[_-]?key|"
             r"signing[_-]?key|encryption[_-]?key|access[_-]?key|"
             r"session[_-]?key|ssh[_-]?key|auth|otp|pin|cvv|cvc|salt|"
             r"seed|mnemonic|cookie|session|bearer|pwd|psk|pass|key|code|phrase|totp|jwt|mfa")
_LABEL = (r"(?P<label>_?(?:[A-Za-z0-9][A-Za-z0-9_.\-]{0,40}?)?(?i:" +
          _LABEL_KW + r")[A-Za-z0-9_.\-]{0,24}"
          r"|(?:api|secret|private|master|signing|encryption|access|"
          r"session|ssh|shared|consumer|client|db|database|user|admin|"
          r"service|webhook|cookie|jwt|auth|bearer|refresh|csrf|xsrf|"
          r"public)[ ](?:key|token|secret|password|code|credential)"
          r"|(?:auth|security|verification|recovery|backup|access|"
          r"otp|login|confirmation|reset|invite)[ ]code"
          r"|(?:seed|recovery|secret)[ ]phrase)")
_LABEL_TRIGGERS = ("password", "secret", "token", "key", "pass", "cred",
                   "auth", "otp", "pin", "cvv", "cvc", "salt", "seed",
                   "cookie", "session", "pwd", "psk", "mnemonic", "bearer",
                   "code", "phrase", "totp", "jwt", "mfa")
# Value incl. short config values; find_redactions restricts <4 chars
# to '=' syntax (password=ab1) or digit codes (cvv: 123), so prose
# like "Secret: the meeting..." keeps its short first word.
_VALUE_ANY = (r"""(?:"(?P<v1>(?:\\.|[^"\\]){1,})"|'(?P<v2>[^']{1,})'"""
              r"""|["']?(?P<v3>[^\s"',;}\]]{1,}))""")

# (type, regex, triggers) — triggers are lowercase substrings, any of
# which must appear before the pattern runs (huge-input fast path);
# None = always run, "digit" = any digit must be present. The secret is
# in a 'v*' group if present, else the whole match.
PATTERNS = [
    # Tempered body: a BEGIN with no END cannot make this scan the whole file.
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----(?:(?!-----BEGIN).)*?-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----", re.S), ("-----begin",)),
    # Truncated block: header + base64 body lines, END marker lost.
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----[ \t]*\r?\n(?:[A-Za-z0-9+/=]{16,}[ \t]*\r?\n?)+"), ("-----begin",)),
    ("seed_phrase", re.compile(r"(?i)\b(?:mnemonic|seed phrase|recovery phrase|secret phrase|wallet seed|seed)\s*[:=]?\s*(?P<v>(?:[a-z]{3,8} ){11,23}[a-z]{3,8})\b"), ("mnemonic", "seed", "recovery phrase", "secret phrase")),
    ("aws_key", re.compile(r"\b(?i:AKIA|ASIA|ABIA|ACCA)(?=[0-9A-Za-z]*\d)[0-9A-Za-z]{16}\b"), ("akia", "asia", "abia", "acca")),
    # Multi-word passphrase after an explicit password/passphrase label:
    # redact to end of line unless it reads as policy prose.
    ("kv_secret", re.compile(r"(?i)\b(?:password|passphrase)\s*[:=]\s*(?P<v>(?!(?:minimum|must|required|policy)\b)[A-Za-z]+(?: [A-Za-z]+){2,})\s*$", re.M), ("password", "passphrase")),
    ("kv_secret", re.compile(r"(?i)\b(?:" + _STRONG_KEYS + r")\s+is\s+(?P<v>[^\s]{4,})"), ("password", "secret", "api", "token", "private", "passwd", "pwd")),
    # Triple-quoted value (Python/TOML): password = """...""" spanning lines.
    ("kv_secret", re.compile(r"(?is)\b(?:" + _STRONG_KEYS + r"|" + _GENERIC_KEYS + r")\b[\"']?\s*[:=]\s*(?:\"\"\"|''')(?P<v>.{4,}?)(?:\"\"\"|''')"), ('"""', "'''")),
    # Kubernetes env pair: - name: API_KEY / value: <secret> on next line.
    ("kv_secret", re.compile(r"(?im)^[ \t]*-[ \t]*name:\s*[A-Za-z0-9_-]*?(?:" + _STRONG_KEYS + r"|" + _GENERIC_KEYS + r")[A-Za-z0-9_-]*\s*\r?\n[ \t]*value:\s*[\"']?(?P<v>[^\s\"']{4,})"), ("name:",)),
    ("ansible_vault", re.compile(r"\$ANSIBLE_VAULT;[^\n]*\n(?:[0-9a-fA-F]{16,}[ \t]*\r?\n?)+"), ("ansible_vault",)),
    ("digest_response", re.compile(r"(?i)\bresponse\s*=\s*\"(?P<v>[0-9a-f]{16,})\""), ("response",)),
    # Webhook URLs are bearer secrets whole: anyone holding one can post.
    ("webhook_url", re.compile(r"https://hooks\.slack\.com/services/T[A-Z0-9]{6,}/B[A-Z0-9]{6,}/[A-Za-z0-9]{16,}"), ("hooks.slack.com",)),
    ("webhook_url", re.compile(r"https://(?:discord|discordapp)\.com/api/webhooks/\d{10,}/[A-Za-z0-9_-]{20,}"), ("webhooks/",)),
    # Any Authorization scheme (Negotiate/NTLM/Hawk/AWS4-...): the
    # credential after the scheme word is the secret. Without this,
    # generic kv redacted only the scheme name and leaked the token.
    ("auth_credential", re.compile(r"(?i)\bauthorization\s*[:=]\s*(?:[A-Za-z][A-Za-z0-9_-]*\s+)(?P<v>[A-Za-z0-9._~+/=-]{8,})"), ("authorization",)),
    # Labelled HMAC/AWS signature (hex or base64, digit+letter checked
    # in find_redactions so "signature: pending" prose stays).
    ("signature", re.compile(r"(?i)\bsignature\s*[:=]\s*[\"']?(?P<v>[A-Za-z0-9+/=_-]{24,})"), ("signature",)),
    # Well-known session cookie names whose label alone is the context.
    ("kv_secret", re.compile(r"(?i)\b(?:phpsessid|jsessionid|asp\.net_sessionid|laravel_session|connect\.sid)\s*=\s*(?P<v>[^\s;\"']{8,})"),
     ("phpsessid", "jsessionid", "sessionid", "laravel_session", "connect.sid")),
    # Custom auth headers: X-Anything-Token/Key/Auth/Secret: <value>.
    ("kv_secret", re.compile(r"(?im)^[ \t]*x-[a-z0-9-]*?(?:token|key|auth|secret)\s*:\s*(?P<v>\S{8,})"), ("x-",)),
    ("cli_credential", re.compile(r"(?i)\bdocker\s+login\b[^\n]*?\s(?:-p|--password)(?:=|\s+)(?P<v>[^\s]{4,})"), ("docker",)),
    ("cli_credential", re.compile(r"(?i)\b(?:wget|curl)\b[^\n]*?\s--(?:password|user)(?:=|\s+)(?P<v>[^\s]{4,})"), ("wget", "curl")),
    # netrc / .pgpass credential files: context makes the last field a
    # password even when it is a plain word with no digit or symbol.
    ("kv_secret", re.compile(r"(?i)\bmachine\s+\S+\s+login\s+\S+\s+password\s+(?P<v>\S{4,})"), ("machine",)),
    ("kv_secret", re.compile(r"(?m)^[^:\s]+:\d{2,5}:[^:\s]+:[^:\s]+:(?P<v>(?=\S*\d)[^\s:]{4,})\s*$"), (":",)),
    # Unclosed quoted value (truncated JSON/log): redact to end of line
    # so the tail of a spaced secret cannot leak past the first word.
    ("kv_secret", re.compile(r"(?im)\b(?:" + _STRONG_KEYS + r"|" + _GENERIC_KEYS + r")\b[\"']?\s*[:=]\s*[\"'](?P<v>[^\"'\n]{4,})$"),
     ("password", "secret", "api", "token", "private", "passwd", "pwd", "session", "cookie", "authorization", "credential")),
    # Short config-syntax values: password=ab1 is a password even at
    # 1-3 chars; stopword values (true/yes/null) are filtered later.
    ("kv_secret", re.compile(r"(?i)\b(?:" + _STRONG_KEYS + r")\b[\"']?\s*=\s*[\"']?(?P<v>[^\s\"',;}\]]{1,3})(?=$|[\s\"',;}\]])"),
     ("password", "passwd", "passphrase", "secret", "api", "token", "private", "pwd", "psk")),
    # password=Bearer <token> is ONE secret, not a kv value "Bearer"
    # plus a separate bearer token.
    ("kv_secret", re.compile(r"(?i)\b(?:" + _STRONG_KEYS + r"|" + _GENERIC_KEYS + r")\b[\"']?\s*[:=]\s*(?P<v>(?:Bearer|Token|Basic)\s+[A-Za-z0-9._~+/=-]{8,})"), ("bearer", "basic")),
    ("cli_credential", re.compile(r"(?i)\bsshpass\s+-p\s+(?P<v>[^\s]{4,})"), ("sshpass",)),
    ("cli_credential", re.compile(r"(?i)\bredis-cli\b[^\n]*?\s(?:-a|--pass)\s+(?P<v>[^\s]{4,})"), ("redis-cli",)),
    # YAML block scalar under a secret key: header kept, indented body gone.
    ("kv_secret", re.compile(r"(?im)^[ \t]*[\"']?(?:" + _STRONG_KEYS + r"|" + _GENERIC_KEYS + r")\b[\"']?\s*:\s*[>|][+-]?\d*\s*(?:#.*)?\r?\n(?P<v>(?:[ \t]+[^\n]*(?:\r?\n|$)|[ \t]*\r?\n)+)"),
     ("|", ">")),
    # YAML anchor/tag before the value: password: &pw value / !!str value.
    ("kv_secret", re.compile(r"(?i)[\"']?(?:" + _STRONG_KEYS + r"|" + _GENERIC_KEYS + r")\b[\"']?\s*[:=]\s*(?:&\S+\s+|!!?\w+\s+)+" + _VALUE),
     ("&", "!")),
    # Dockerfile space form: ENV API_KEY value (ENV PATH ... kept).
    ("kv_secret", re.compile(r"(?im)^[ \t]*ENV[ \t]+[A-Za-z0-9_-]*?(?:" + _STRONG_KEYS + r"|" + _GENERIC_KEYS + r")[A-Za-z0-9_-]*[ \t]+(?P<v>\S{4,})"), ("env",)),
    # Terraform: variable "db_password" { default = "..." }
    ("kv_secret", re.compile(r"(?is)\bvariable\s+\"[^\"]*?(?:" + _STRONG_KEYS + r"|" + _GENERIC_KEYS + r")[^\"]*\"\s*\{.{0,600}?\bdefault\s*=\s*[\"'](?P<v>[^\"']{4,})[\"']"), ("variable",)),
    # HTML password input, value before or after type.
    ("kv_secret", re.compile(r"(?is)<input\b[^>]*\btype\s*=\s*[\"']password[\"'][^>]*\bvalue\s*=\s*[\"'](?P<v>[^\"']{4,})[\"']"), ("<input",)),
    ("kv_secret", re.compile(r"(?is)<input\b[^>]*\bvalue\s*=\s*[\"'](?P<v>[^\"']{4,})[\"'][^>]*\btype\s*=\s*[\"']password[\"']"), ("<input",)),
    # Password hashes (htpasswd/shadow/bcrypt/argon2/crypt) are credentials.
    ("password_hash", re.compile(r"\$(?:2[aby]\$\d{2}\$[./A-Za-z0-9]{53}|argon2(?:id|i|d)\$[^\s:]{10,}|apr1\$[./A-Za-z0-9]+\$[./A-Za-z0-9]+|[156y]\$(?:rounds=\d+\$)?[./A-Za-z0-9]+\$[./A-Za-z0-9]+)"), ("$",)),
    # Cloudflare/Heroku labelled values (bare 40-char/UUID forms).
    ("provider_token", re.compile(r"(?i)\b(?:cloudflare|heroku)(?:[_ -]?(?:api[_ -]?)?(?:key|token))?\s*[:=]\s*(?P<v>[0-9A-Za-z][0-9A-Za-z_-]{19,})"), ("cloudflare", "heroku")),
    # Space/tab separated strong key (netrc, aws configure set, properties):
    # value must look like a secret (digit/symbol), prose words are kept.
    ("kv_secret", re.compile(r"(?i)\b(?:" + _STRONG_KEYS + r")\b[ \t]+(?P<v>(?=\S*[0-9/_+=.\-])\S{4,})"),
     ("password", "secret", "api", "token", "private", "passwd", "pwd")),
    # --- generic secret labels (battery v10) ---
    # --- battery v11 reserve fixes ---
    # Multi-word passphrase tail after 'is'/':' for ANY secret label
    # (token is correct horse battery), not just password/passphrase.
    # First word must not be prose/policy (required/the/authenticated);
    # tail stops before a following key=value field or punctuation.
    ("kv_secret", re.compile(r"(?im)(?<![A-Za-z0-9_.])[\"']?" + _LABEL + r"[\"']?\s*(?:\bis\b|:)\s*(?P<v>(?!(?:the|a|an|required|must|minimum|policy|authenticated|valid|invalid|expired|reset|changed|missing|present|provided|empty|enabled|disabled|development|production|staging|pending|unknown|none|null|true|false|yes|no)\b)[A-Za-z]{2,}(?: [A-Za-z]{2,}){2,})(?=\s+\w+=|\s*[.;,]|\s*$)"), _LABEL_TRIGGERS),
    # Bracketed label: [password] value / (token) value / {secret}: value
    ("kv_secret", re.compile(r"(?i)[\[({]\s*" + _LABEL + r"\s*[\])}]\s*[:=]?\s*" + _VALUE_ANY), _LABEL_TRIGGERS),
    # Ambiguous bare labels (refresh/access/sid/csrf/private/signing/
    # encryption/client_id/signature) redact ONLY secret-looking
    # values (mixed case+digit, 8+): refresh=30, access=granted,
    # signature=pending stay byte-identical.
    ("kv_secret", re.compile(r"(?i)\b(?:refresh|access|sid|csrf|xsrf|private|signing|encryption|client[_-]?id|signature|session[_-]?key)\s*[:=]\s*[\"']?(?P<v>(?=[A-Za-z0-9._~+/=-]*\d)(?=[A-Za-z0-9._~+/=-]*[A-Z])(?=[A-Za-z0-9._~+/=-]*[a-z])[A-Za-z0-9._~+/=-]{8,})"), ("refresh", "access", "sid", "csrf", "private", "signing", "encryption", "client", "signature")),
    # Leet / digit-suffixed password labels: passw0rd=, p@ssword=,
    # password1=, password123= (config syntax only, prose-safe).
    ("kv_secret", re.compile(r"(?i)\b(?:passw0rd|p@ssword|p@ssw0rd|password\d{1,4}|passwd\d{1,4})\s*[:=]\s*" + _VALUE_ANY), ("passw", "p@ss")),
    # Double URL-encoded separator: password%253Dvalue
    ("kv_secret", re.compile(r"(?i)(?<![A-Za-z0-9_.])[\"']?" + _LABEL + r"[\"']?\s*%253[da]\s*" + _VALUE_ANY), _LABEL_TRIGGERS),
    # Unclosed quoted value under a generic label: tail to end of line.
    ("kv_secret", re.compile(r"(?im)(?<![A-Za-z0-9_.])[\"']?" + _LABEL + r"[\"']?\s*[:=]\s*[\"'](?P<v>[^\"'\n]{4,})$"), _LABEL_TRIGGERS),
    # YAML block scalar under a generic label.
    ("kv_secret", re.compile(r"(?im)^[ \t]*[\"']?" + _LABEL + r"[\"']?\s*:\s*[>|][+-]?\d*\s*(?:#.*)?\r?\n(?P<v>(?:[ \t]+[^\n]*(?:\r?\n|$)|[ \t]*\r?\n)+)"), ("|", ">")),
    # Triple-quoted value under a generic label.
    ("kv_secret", re.compile(r"(?is)(?<![A-Za-z0-9_.])[\"']?" + _LABEL + r"[\"']?\s*[:=]\s*(?:\"\"\"|''')(?P<v>.{4,}?)(?:\"\"\"|''')"), ('"""', "'''")),
    # YAML anchor/tag before a generic label's value.
    ("kv_secret", re.compile(r"(?i)(?<![A-Za-z0-9_.])[\"']?" + _LABEL + r"[\"']?\s*[:=]\s*(?:&\S+\s+|!!?\w+\s+)" + _VALUE), ("&", "!")),
    # XML element named for a secret: <db_password>value</db_password>,
    # including a CDATA body: <password><![CDATA[value]]></password>.
    ("kv_secret", re.compile(r"(?i)<" + _LABEL + r"\s*><!\[CDATA\[(?P<v>.{4,}?)\]\]>"), ("<",)),
    ("kv_secret", re.compile(r"(?i)<" + _LABEL + r"\s*>(?P<v>[^<]{4,})</"), ("<",)),
    # Array of secrets under a generic label: passwords=["...", "..."]
    # redacts the whole bracket body, not just the first element.
    ("kv_secret", re.compile(r"(?i)(?<![A-Za-z0-9_.])[\"']?" + _LABEL + r"[\"']?\s*[:=]\s*\[(?P<v>[^\]]{4,})\]"), _LABEL_TRIGGERS),
    # TOML inline table: password = { value = "..." }.
    ("kv_secret", re.compile(r"(?i)(?<![A-Za-z0-9_.])[\"']?" + _LABEL + r"[\"']?\s*=\s*\{\s*value\s*=\s*[\"'](?P<v>[^\"']{4,})[\"']"), _LABEL_TRIGGERS),
    # Main generic form: label (=|:|is) value, quoted or bare.
    ("kv_secret", re.compile(r"(?i)(?<![A-Za-z0-9_.])[\"']?" + _LABEL + r"[\"']?\s*(?:[:=]|%3[da]|\bis\b)\s*" + _VALUE_ANY), _LABEL_TRIGGERS),
    # Space/newline-separated generic label (ENV/netrc/properties):
    # value must look secret (digit/symbol), or be a long plain word
    # under a compound label (db_password correcthorsebattery);
    # prose words after a bare label stay (secret ingredient...).
    ("kv_secret", re.compile(r"(?i)(?<![A-Za-z0-9_.])" + _LABEL + r"(?:[ \t]+|\r?\n[ \t]*)(?P<v>(?=\S*[0-9/_+=.\-])\S{4,}|[a-z]{10,})"), _LABEL_TRIGGERS),
    # Kubernetes env pair / Terraform default under a generic label.
    ("kv_secret", re.compile(r"(?im)^[ \t]*-[ \t]*name:\s*[\"']?" + _LABEL + r"[\"']?\s*\r?\n[ \t]*value:\s*[\"']?(?P<v>[^\s\"']{4,})"), ("name:",)),
    ("kv_secret", re.compile(r"(?is)\bvariable\s+\"" + _LABEL + r"\"\s*\{.{0,600}?\bdefault\s*=\s*[\"'](?P<v>[^\"']{4,})[\"']"), ("variable",)),
    ("labelled_id", re.compile(r"(?i)\b(?:passport(?:\s*(?:number|no\.?))?|driver'?s?\s+licen[cs]e(?:\s*(?:number|no\.?))?|medical\s+record(?:\s*(?:number|no\.?))?|mrn|patient\s+id|member\s+id|policy\s+number)\s*[:=#]?\s*(?P<v>[A-Z0-9][A-Z0-9-]{3,})"), ("passport", "licen", "medical", "mrn", "patient", "member", "policy")),
    ("labelled_id", re.compile(r"(?i)\bnational\s+insurance(?:\s+number)?\s*[:=#]?\s*(?P<v>[A-Z]{2} ?\d{2} ?\d{2} ?\d{2} ?[A-D])"), ("national insurance",)),
    ("labelled_id", re.compile(r"(?i)\bnhs(?:\s+number)?\s*[:=#]?\s*(?P<v>\d{3}[ -]\d{3}[ -]\d{4})"), ("nhs",)),
    ("labelled_id", re.compile(r"(?i)\b(?:sin|social\s+insurance(?:\s+number)?)\s*[:=#]?\s*(?P<v>\d{3}[ -]\d{3}[ -]\d{3})"), ("sin", "social insurance")),
    ("labelled_id", re.compile(r"(?i)\baadhaar(?:\s+number)?\s*[:=#]?\s*(?P<v>\d{4} \d{4} \d{4})"), ("aadhaar",)),
    ("labelled_id", re.compile(r"(?i)\b(?:ein|employer\s+identification(?:\s+number)?)\s*[:=#]?\s*(?P<v>\d{2}-\d{7})"), ("ein", "employer identification")),
    ("labelled_id", re.compile(r"(?i)\b(?:ssn|social\s+security(?:\s+number)?)\s*[:=#]?\s*(?P<v>\d{9})\b"), ("ssn", "social security")),
    ("labelled_id", re.compile(r"(?i)\baccount\s+number\s*[:=#]?\s*(?P<v>\d{8,17})\b"), ("account number",)),
    ("labelled_id", re.compile(r"(?i)\bsort\s+code\s*[:=#]?\s*(?P<v>\d{2}-\d{2}-\d{2})\b"), ("sort code",)),
    ("labelled_id", re.compile(r"(?i)\b(?:tax\s+id|tin)\s*[:=#]?\s*(?P<v>\d{2}-\d{7}|\d{3}-\d{2}-\d{4})\b"), ("tax id", "tin")),
    ("full_name", re.compile(r"(?i)\bfull\s+name\s*[:=]\s*(?P<v>[A-Z][a-z]+(?: [A-Z][a-z]+){1,3})"), ("full name",)),
    ("labelled_id", re.compile(r"(?i)\bvin\s*[:=#]?\s*(?P<v>[A-HJ-NPR-Z0-9]{17})\b"), ("vin",)),
    ("labelled_id", re.compile(r"(?i)\b(?:imei|imsi)\s*[:=#]?\s*(?P<v>\d{15})\b"), ("imei", "imsi")),
    ("labelled_id", re.compile(r"(?i)\biccid\s*[:=#]?\s*(?P<v>\d{19,20})\b"), ("iccid",)),
    ("otp_code", re.compile(r"(?i)\b(?:otp|verification|one[- ]time|security|auth)\s+code\s*(?:is|:|=)?\s*(?P<v>\d{4,8})\b"), ("otp", "verification code", "one-time", "one time", "security code", "auth code")),
    ("otp_code", re.compile(r"(?i)\botp\s*(?:is|:|=)\s*(?P<v>\d{4,8})\b"), ("otp",)),
    ("card_code", re.compile(r"(?i)\b(?:cvv2?|cvc2?|cid)\s*(?:is|:|=)?\s*(?P<v>\d{3,4})\b"), ("cvv", "cvc", "cid")),
    ("card_code", re.compile(r"(?i)\b[a-z0-9_-]*[_-]cvv\s*[:=]\s*(?P<v>\d{3,4})\b"), ("cvv",)),
    ("pin_code", re.compile(r"(?i)\bpin(?:\s+code)?\s*(?:is|:|=)\s*(?P<v>\d{4,8})\b"), ("pin",)),
    ("recovery_code", re.compile(r"(?i)\brecovery\s+code\s*[:=#]?\s*(?P<v>[A-Z0-9]{4}(?:-[A-Z0-9]{4}){2,})"), ("recovery code",)),
    ("coordinates", re.compile(r"(?i)\b(?:coordinates|gps|geolocation)\s*[:=]\s*(?P<v>-?\d{1,3}\.\d{3,}\s*,\s*-?\d{1,3}\.\d{3,})"), ("coordinates", "gps", "geolocation")),
    # Labelled lat/lon pair: lat: 33.7490, lon: -84.3880 (either order,
    # lat/latitude + lon/lng/longitude). The pair is the location.
    ("coordinates", re.compile(r"(?i)\b(?:lat|latitude)\s*[:=]\s*(?P<v>-?\d{1,2}\.\d{3,}\s*[,;]\s*(?:lon|lng|longitude)\s*[:=]\s*-?\d{1,3}\.\d{3,})"), ("lat",)),
    ("coordinates", re.compile(r"(?i)\b(?:lon|lng|longitude)\s*[:=]\s*(?P<v>-?\d{1,3}\.\d{3,}\s*[,;]\s*(?:lat|latitude)\s*[:=]\s*-?\d{1,2}\.\d{3,})"), ("lon", "lng", "longitude")),
    ("home_address", re.compile(r"(?i)\b(?:home|mailing|street|postal)\s+address\s*[:=]\s*(?P<v>[^\n]{8,})"), ("home address", "mailing address", "street address", "postal address")),
    ("dob", re.compile(r"(?i)\b(?:dob|date[_ ]of[_ ]birth)\s*[:=]?\s*(?P<v>(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|jun(?:e)?|jul(?:y)?|aug(?:ust)?|sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)\s+\d{1,2},?\s+\d{4}|\d{1,2}[- ](?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|jun(?:e)?|jul(?:y)?|aug(?:ust)?|sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)[- ]\d{4})"), ("dob", "birth")),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+\s*(?:\[at\]|\(at\)|\{at\})\s*[A-Za-z0-9.-]+\s*(?:\[dot\]|\(dot\)|\{dot\}|\.)\s*[A-Za-z]{2,}\b", re.I), ("[at]", "(at)", "{at}")),
    ("dob", re.compile(r"(?i)\b(?:dob|date[_ ]of[_ ]birth)\s*[:=]?\s*(?P<v>\d{1,4}[-/]\d{1,2}[-/]\d{1,4})"), ("dob", "birth")),
    ("bank_routing", re.compile(r"(?i)\b(?:routing(?:[_ ]number)?|aba)\s*[:=#]?\s*(?P<v>\d{9})\b"), ("routing", "aba")),
    ("provider_token", re.compile(
        r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{20,}|"
        r"xox[baprs]-[A-Za-z0-9-]{10,}|[sr]k_(?:live|test)_[A-Za-z0-9]{16,}|"
        r"whsec_[A-Za-z0-9]{16,}|AIza[0-9A-Za-z_-]{35}|npm_[A-Za-z0-9]{36,}|"
        r"sk-ant-[A-Za-z0-9_-]{20,}|sk-proj-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9]{32,}|"
        r"SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|glpat-[A-Za-z0-9_-]{16,}|"
        r"hf_[A-Za-z0-9]{20,}|shp(?:at|pa|ca|ss)_[0-9a-fA-F]{32}|"
        r"SK[0-9a-f]{32}|dop_v1_[0-9a-f]{64}|ntn_[0-9A-Za-z]{20,}|"
        r"dckr_pat_[A-Za-z0-9_-]{16,}|pypi-[A-Za-z0-9_-]{16,}|"
        r"key-[0-9a-f]{32}|EAAC[A-Za-z0-9]{20,}|lin_api_[0-9a-f]{40}|"
        r"sbp_[0-9a-f]{40}|r8_[A-Za-z0-9]{20,}|gsk_[A-Za-z0-9]{30,}|"
        r"xai-[A-Za-z0-9]{30,}|EAAA[A-Za-z0-9_-]{40,}|"
        r"ya29\.[A-Za-z0-9_-]{20,}|1//0[A-Za-z0-9_-]{20,}|"
        r"cf(?:k|ut|at|ast|oat)_[A-Za-z0-9]{20,}|sb_secret_[A-Za-z0-9_-]{16,}|"
        r"re_(?=[A-Za-z0-9]*\d)(?=[A-Za-z0-9]*[A-Z])[A-Za-z0-9]{20,}|"
        r"sq0(?:atp|csp|idp)-[A-Za-z0-9_-]{16,}|FLWSECK_(?:TEST|LIVE)-[A-Za-z0-9-]{16,}|"
        r"GOCSPX-[A-Za-z0-9_-]{16,}|pplx-[A-Za-z0-9]{20,}|"
        r"dapi[0-9a-f]{24,}|vc[picrk]_[A-Za-z0-9]{20,}|"
        r"AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{40,})\b"), None),
    # Generic slug_env_entropy convention (hundreds of APIs copied the
    # Stripe shape); publishable pk_ forms are public and excluded, and
    # the value must mix digit+upper+lower so ordinary IDs stay.
    ("provider_token", re.compile(
        r"\b(?!(?:pk|sk|rk)_)[a-z][a-z0-9]{1,20}_"
        r"(?:live|test|prod|production)_"
        r"(?=[A-Za-z0-9]*\d)(?=[A-Za-z0-9]*[A-Z])(?=[A-Za-z0-9]*[a-z])"
        r"[A-Za-z0-9]{16,}\b"), ("_live_", "_test_", "_prod")),
    ("provider_token", re.compile(r"\b\d{8,10}:AA[A-Za-z0-9_-]{30,}\b"), (":aa",)),
    ("provider_token", re.compile(r"\b[MN][A-Za-z0-9_-]{23,27}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,40}\b"), None),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]{4,}){2,4}={0,2}(?![A-Za-z0-9_-])"), ("eyj",)),
    ("crypto_wallet", re.compile(r"\b(?:bc1|ltc1|tb1|addr1|cosmos1)[ac-hj-np-z02-9]{11,90}\b"), ("bc1", "ltc1", "tb1", "addr1", "cosmos1")),
    ("crypto_wallet", re.compile(r"\b0x[0-9a-fA-F]{40}\b"), ("0x",)),
    ("crypto_wallet", re.compile(r"\bbitcoincash:[qp][a-z0-9]{41}\b"), ("bitcoincash:",)),
    ("crypto_wallet", re.compile(r"\b(?:xprv[1-9A-HJ-NP-Za-km-z]{100,}|[13][1-9A-HJ-NP-Za-km-z]{25,34}|[LM][1-9A-HJ-NP-Za-km-z]{26,33}|D[1-9A-HJ-NP-Za-km-z]{25,34}|r[1-9A-HJ-NP-Za-km-z]{24,34}|T[1-9A-HJ-NP-Za-km-z]{33}|[5KL][1-9A-HJ-NP-Za-km-z]{50,51})\b"), None),
    ("crypto_wallet", re.compile(r"(?i)\b(?:solana|sol)(?:\s+wallet|\s+address)?\s*[:=]?\s*(?P<v>[1-9A-HJ-NP-Za-km-z]{32,45})\b"), ("solana", "sol ")),
    ("query_secret", re.compile(r"(?i)[?&](?:[a-z0-9_-]*?(?:signature)|sig|code|auth)=(?P<v>[A-Za-z0-9._~%+/=-]{8,})"), ("?",)),
    ("bearer_token", re.compile(r"(?i)\b(?:Bearer|Token|ApiKey)\s*:?\s+(?P<v>[A-Za-z0-9._~+/=-]{8,})"), ("bearer", "token", "apikey")),
    ("cli_credential", re.compile(r"(?i)(?:\bcurl\b[^\n]*?\s-u\s+[^\s:]+:|\b(?:mysql|mariadb)\b[^\n]*?\s-p)(?P<v>[^\s]{4,})"), ("curl", "mysql", "mariadb")),
    ("basic_auth", re.compile(r"(?i)\bBasic\s+(?P<v>[A-Za-z0-9+/]{8,}={0,2})"), ("basic",)),
    ("kv_secret", re.compile(r"(?i)[\"']?(?:" + _STRONG_KEYS + r")\b[\"']?\s*(?:[:=]|%3[da])\s*" + _VALUE), ("password", "passwd", "passphrase", "secret", "api", "token", "private", "pwd", "sshpass", "accountkey", "account_key", "bindpw", "sharedaccess", "shared_access", "psk", "preshared", "pre-shared", "pre_shared", "oauth")),
    ("kv_secret", re.compile(r"(?i)[\"']?(?:" + _GENERIC_KEYS + r")\b[\"']?\s*(?:[:=]|%3[da])\s*"
                             r"""(?:"(?P<v1>(?:\\.|[^"\\]){8,})"|'(?P<v2>[^']{8,})'|["']?(?P<v3>[^\s"',;}\]]{8,}))"""), ("token", "session", "cookie", "authorization", "credential")),
    ("xml_secret", re.compile(r"(?i)<(?:" + _STRONG_KEYS + r")\s*>(?P<v>[^<]{4,})</"), ("<",)),
    ("url_credential", re.compile(r"://[^/\s:@]*:(?P<v>[^/\s?#]{3,})@(?=(?:[^/\s@]+\.[^/\s@]+|[^/\s@]+:\d+|localhost)(?:[/\s?#]|$))"), ("://",)),
    ("url_credential", re.compile(r"://[^/\s:@]*:(?P<v>[^/\s?#]*@[^/\s?#]+)@(?=[A-Za-z0-9.-]+(?::\d+)?/)"), ("://",)),
    ("url_credential", re.compile(r"://[^/\s:@]*:(?P<v>[^/\s@]{3,})@"), ("://",)),
    # Token-only userinfo (git clone https://<token>@host/...): long
    # and digit/symbol-bearing, so https://bob@example.com/ profiles stay.
    ("url_credential", re.compile(r"://(?P<v>(?=[^/\s:@]*[\d._~-])[^/\s:@]{12,})@(?=[^/\s]+/)"), ("://",)),
    ("email", re.compile(r"(?i)\bmailto:(?P<v>[\w.+-]+@[\w-]+(?:\.[\w-]+)*\.[^\W\d_]{2,})"), ("mailto:",)),
    ("email", re.compile(r"(?<!:)(?<!://)\b[\w.+-]+@[\w-]+(?:\.[\w-]+)*\.[^\W\d_]{2,}\b"), ("@",)),
    ("ssn", re.compile(r"\b\d{3}[- .]\d{2}[- .]\d{4}\b"), "digit"),
    ("iban", re.compile(r"\b[A-Za-z]{2}\d{2}(?:[ -]?[A-Za-z0-9]{4}){2,7}(?:[ -]?[A-Za-z0-9]{1,3})?\b"), "digit"),
    ("card", re.compile(r"\b(?:\d[ .-]?){12,18}\d\b"), "digit"),
    ("phone", re.compile(r"(?i)\b(?:phone|tel|mobile|cell)(?:\s+number)?\s*(?:[:=]|is)\s*(?P<v>\+?1?\d{10})\b"), ("phone", "tel", "mobile", "cell")),
    ("phone", re.compile(r"(?<!\d)(?:\+?1[\s.-]?)?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}(?!\d)"), "digit"),
    ("phone", re.compile(r"(?<!\d)\+\d{1,3}[\s.-]\d{2,4}[\s.-]\d{3,4}[\s.-]\d{4}(?!\d)"), "+"),
    # International two-group form: +91 98765 43210, +61 412 345 678.
    ("phone", re.compile(r"(?<!\d)\+\d{1,3}[\s.-]\d{4,5}[\s.-]\d{4,5}(?!\d)"), "+"),
    ("ipv6", re.compile(r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Fa-f:])"), ":"),
    ("ipv4", re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"), "digit"),
]

# Detection runs on a normalised view so zero-width characters, Cyrillic
# homoglyphs and fullwidth forms cannot smuggle a key name past the
# patterns. Every normalised char maps back to an original index, so
# spans (and hashes) always cover the original bytes.
_CONFUSABLES = dict(zip("аеорсхуАВЕКМНОРСТХ", "aeopcxyABEKMHOPCTX"))
# Format/bidi/combining characters dropped from the detection view:
# zero-width, RTL/LTR marks and overrides, isolates, soft hyphen,
# combining accents. Dropping them can only join a smuggled key name
# back together; benign text is unchanged in the output.
_DROP_RANGES = ((0x0300, 0x036f), (0x1ab0, 0x1aff), (0x1dc0, 0x1dff),
                (0x20d0, 0x20ff), (0xfe20, 0xfe2f), (0x200b, 0x200f),
                (0x202a, 0x202e), (0x2060, 0x206f))
_DROP = {"\ufeff", "\u00ad", "\u061c", "\u180e", "\x7f"}
_UNICODE_SPACES = {"\u00a0", "\u1680", "\u202f", "\u205f", "\u3000"} | \
    {chr(c) for c in range(0x2000, 0x200b)}

_SPECIAL_RE = re.compile(
    "[\x00-\x08\x0b\x0c\x0e-\x1f\x7f"
    "\u0300-\u036f\u1ab0-\u1aff\u1dc0-\u1dff\u20d0-\u20ff\ufe20-\ufe2f"
    "\u2000-\u200f\u202a-\u202e\u2060-\u206f\ufeff\u00ad\u061c\u180e"
    "\u00a0\u1680\u202f\u205f\u3000\uff01-\uff5e"
    "\u0430\u0435\u043e\u0440\u0441\u0445\u0443"
    "\u0410\u0412\u0415\u041a\u041c\u041d\u041e\u0420"
    "\u0421\u0422\u0425]|\\\\\r?\n"
    r"|&(?:#\d{1,7}|#[xX][0-9a-fA-F]{1,6});|\\u[0-9a-fA-F]{4}|\\x[0-9a-fA-F]{2}")
_ANSI_RE = re.compile(r"\x1b(?:\[[0-9;?]*[A-Za-z]|\][^\x07\x1b]*(?:\x07|\x1b\\)|.)", re.S)
# Encoded single characters that can smuggle a key name or separator:
# HTML entities (&#119; &#x77;) and string escapes (\u0077 \x77).
_ENCODED_CHAR_RE = re.compile(
    r"&(?:#(\d{1,7})|#[xX]([0-9a-fA-F]{1,6}));"
    r"|\\u([0-9a-fA-F]{4})|\\x([0-9a-fA-F]{2})")

def _dropped(ch):
    o = ord(ch)
    return ch in _DROP or o < 0x20 and ch not in "\t\n\r" or \
        any(lo <= o <= hi for lo, hi in _DROP_RANGES)

def _normalise(text, join_continuations=True):
    # Fast path: nothing to normalise -> identity mapping (index None).
    # Otherwise index[k]/ends[k] give the original span of norm char k
    # (an encoded char spans several original characters).
    if not _SPECIAL_RE.search(text):
        return text, None, None
    out, index, ends = [], [], []
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch in "&\\":
            m = _ENCODED_CHAR_RE.match(text, i)
            if m:
                digits = next(g for g in m.groups() if g is not None)
                base = 10 if m.group(1) else 16
                code = int(digits, base)
                if 0x20 <= code < 0x7f:
                    out.append(chr(code)); index.append(i)
                    ends.append(m.end()); i = m.end(); continue
        if ch == "\\" and text[i + 1:i + 2] == "\n":
            if join_continuations:
                i += 2                  # shell line continuation joins
            else:
                i += 1                  # keep the newline as a boundary
            continue
        if ch == "\\" and text[i + 1:i + 3] == "\r\n":
            i += 3 if join_continuations else 1
            continue
        if ch == "\x1b":                # ANSI escape sequence
            m = _ANSI_RE.match(text, i)
            i = m.end() if m else i + 1
            continue
        if _dropped(ch):
            i += 1; continue
        if ch in _UNICODE_SPACES:
            ch = " "
        elif "\uff01" <= ch <= "\uff5e":          # fullwidth ASCII
            ch = chr(ord(ch) - 0xFEE0)
        ch = _CONFUSABLES.get(ch, ch)
        out.append(ch); index.append(i); ends.append(i + 1); i += 1
    return "".join(out), index, ends

_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

_B58_XRP = "rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz"

def _base58check_ok(value, alphabet=_B58):
    """True if value is base58check (payload + 4-byte double-SHA256
    checksum). Random base58-looking strings fail with prob. ~1-2^-32,
    so wallet patterns do not eat ordinary IDs. XRP uses its own
    alphabet ordering."""
    if any(ch not in alphabet for ch in value):
        return False
    n = 0
    for ch in value:
        n = n * 58 + alphabet.index(ch)
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    raw = b"\x00" * (len(value) - len(value.lstrip(alphabet[0]))) + raw
    if len(raw) < 5:
        return False
    payload, check = raw[:-4], raw[-4:]
    return hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4] == check

def _bech32_ok(value):
    """Bech32/bech32m checksum (BIP-173/350) for bc1/ltc1/addr1/..."""
    if value.lower() != value and value.upper() != value:
        return False
    value = value.lower()
    pos = value.rfind("1")
    if pos < 1 or pos + 7 > len(value):
        return False
    charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
    try:
        data = [charset.index(c) for c in value[pos + 1:]]
    except ValueError:
        return False
    hrp = value[:pos]
    vals = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp] + data
    chk = 1
    for v in vals:
        top = chk >> 25
        chk = (chk & 0x1ffffff) << 5 ^ v
        for i, gen in enumerate((0x3b6a57b2, 0x26508e6d, 0x1ea119fa,
                                 0x3d4233dd, 0x2a1462b3)):
            if (top >> i) & 1:
                chk ^= gen
    return chk in (1, 0x2bc830a3)

def luhn_ok(digits):
    s, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d = d * 2 - 9 if d * 2 > 9 else d * 2
        s += d; alt = not alt
    return s % 10 == 0

# Encoded layers: a base64/hex blob whose decoded form itself contains
# a secret (password=..., user:pass, private-key header, provider
# token) is redacted whole. Benign blobs (images, hashes, checksums)
# decode to binary or indicator-free text and are kept. Depth-capped
# so double-encoding is caught without unbounded recursion.
_B64_RE = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])"
                     r"|(?<![A-Za-z0-9_+/-])[A-Za-z0-9_-]{16,}={0,2}(?![A-Za-z0-9_-])")
_HEX_RE = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}){16,}(?![0-9A-Fa-f])")
_DECODE_HINT = re.compile(r"(?i)password|passwd|secret|token|api[_-]?key|auth|"
                          r"bearer|begin|credential|private|@|:|ghp_|sk-|xox")
_USER_PASS = re.compile(r"[A-Za-z0-9._%+-]{1,64}:(?P<p>[^\s:]{6,})")

def _decoded_is_secret(data, depth):
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    if not text:
        return False
    if not _DECODE_HINT.search(text) and not re.fullmatch(
            r"[A-Za-z0-9+/=_-]{16,}|(?:[0-9A-Fa-f]{2}){16,}", text.strip()):
        return False
    printable = sum(c.isprintable() or c in "\n\t\r" for c in text)
    if printable < 0.95 * len(text):
        return False
    m = _USER_PASS.fullmatch(text.strip())
    if m and (any(c.isdigit() for c in m.group("p")) or
              (any(c.isupper() for c in m.group("p")) and
               any(c.islower() for c in m.group("p")))):
        return True
    return bool(find_redactions(text, depth + 1))

def _encoded_candidates(norm, index, ends, depth):
    """(start, prio, neglen, end, type) in ORIGINAL coordinates."""
    out, budget, cache = [], 32 * 1024 * 1024, {}
    # MIME-wrapped base64 (76-col lines): decode the joined block; a
    # secret inside redacts the whole block, benign wrapped images
    # decode to binary and stay.
    # Line-anchored and length-bounded: an unbounded {40,} here is
    # quadratic on a multi-MB single-line blob with no newline.
    for m in re.finditer(r"(?<![A-Za-z0-9+/=])(?:[A-Za-z0-9+/]{12,120}={0,2}\r?\n){1,}"
                         r"[ \t]*[A-Za-z0-9+/]{4,120}={0,2}", norm):
        blob = re.sub(r"\s", "", m.group())
        if len(blob) > 2 * 1024 * 1024:
            continue
        try:
            data = base64.b64decode(blob + "=" * (-len(blob) % 4),
                                    validate=False)
        except (binascii.Error, ValueError):
            continue
        if not _decoded_is_secret(data, depth):
            continue
        if index is None:
            o_start, o_end = m.start(), m.end()
        else:
            o_start, o_end = index[m.start()], ends[m.end() - 1]
        out.append((o_start, 2, -(o_end - o_start), o_end,
                    "encoded_secret"))
    for rx, is_hex in ((_B64_RE, False), (_HEX_RE, True)):
        for m in rx.finditer(norm):
            blob = m.group()
            if len(blob) > 2 * 1024 * 1024 or budget <= 0:
                continue
            # JWT segments are handled by the jwt pattern, not here.
            if norm[m.start() - 1:m.start()] == "." or \
                    norm[m.end():m.end() + 1] == ".":
                continue
            # A blob directly labelled password=/api_key=/... is already
            # redacted by the kv patterns; decoding it adds nothing.
            if re.search(r"(?i)(?:password|passwd|secret|api[_-]?key|token|"
                         r"credential|authorization)\s*[:=]\s*$",
                         norm[max(0, m.start() - 40):m.start()]):
                continue
            budget -= len(blob)
            if (blob, is_hex) not in cache:
                try:
                    if is_hex:
                        data = bytes.fromhex(blob)
                    else:
                        padded = blob + "=" * (-len(blob) % 4)
                        data = base64.b64decode(padded, altchars=b"-_",
                                                validate=False)
                    cache[(blob, is_hex)] = _decoded_is_secret(data, depth)
                except (binascii.Error, ValueError):
                    cache[(blob, is_hex)] = False
            secret = cache[(blob, is_hex)]
            if not secret:
                continue
            if index is None:
                o_start, o_end = m.start(), m.end()
            else:
                o_start, o_end = index[m.start()], ends[m.end() - 1]
            out.append((o_start, 2, -(o_end - o_start), o_end,
                        "encoded_secret"))
    return out

_LABEL_KEYWORDS = {
    "password", "passwd", "passphrase", "passcode", "pass", "pwd",
    "passwords", "passphrases", "passcodes",
    "secret", "secrets", "token", "tokens", "credential", "credentials",
    "auth", "otp", "pin", "cvv", "cvc", "cid", "salt", "seed",
    "mnemonic", "cookie", "session", "bearer", "psk", "key", "keys",
    "totp", "jwt", "mfa",
    "apikey", "presharedkey", "bindpw", "sshpass",
}
# Metadata suffixes: the value describes the secret, it is not one
# (token_count=42, auth_method=oauth, password_policy=...).
_LABEL_META_SUFFIX = {
    "count", "length", "type", "method", "policy", "timeout", "expiry",
    "expires", "expiration", "status", "required", "field", "manager",
    "input", "attempt", "attempts", "reset", "login", "authentication",
    "hint", "question", "visibility", "visible", "format", "algorithm",
    "algo", "version", "rotation", "age", "ttl", "limit", "rate",
    "bucket", "usage", "quota", "header", "name", "url", "endpoint",
    "path", "file", "dir", "provider", "issuer", "ingredient",
    "rejected", "expired", "revoked", "changed", "minimum", "strength",
    "complexity", "history", "recovery", "questionnaire", "label",
    "description", "enabled", "disabled", "mode", "scheme", "protocol",
    "flow", "grant", "scope", "audience", "lifetime", "duration",
}
# Concatenated forms with no separator/camel boundary to split on.
_LABEL_CONCAT_SUFFIX = (
    "apikey", "masterkey", "secretkey", "privatekey", "signingkey",
    "encryptionkey", "accesskey", "sessionkey", "sshkey", "accesstoken",
    "authtoken", "refreshtoken", "idtoken", "sessiontoken",
    "clientsecret", "appsecret", "sharedsecret", "webhooksecret",
    "cookiesecret", "jwtsecret", "dbpassword", "userpassword",
    "adminpassword", "authcode", "otpcode", "pincode", "seedphrase",
    "presharedkey",
)
_CODE_PREFIX = {"auth", "otp", "security", "verification", "recovery",
                "backup", "access", "login", "confirmation", "reset",
                "invite", "one", "two", "factor", "mfa", "2fa", "totp"}

def _label_segments(label):
    parts = []
    for chunk in re.split(r"[_\-.\s]+", label):
        if re.fullmatch(r"[A-Z0-9]+s", chunk):
            parts.append(chunk.lower())  # DB_PASSWORDs, not passwor+ds
            continue
        # camelCase / PascalCase split: masterKey -> master, Key
        parts.extend(p.lower() for p in re.findall(
            r"[A-Z]+(?![a-z])|[A-Z][a-z0-9]*|[a-z0-9]+", chunk) if p)
    return parts

def _secret_label(label):
    """True if a label names a secret value (battery v10).

    Segment-aware: db_password / sessionSecret / "api key" yes;
    monkey / keyboard / author / secretary / compass no. Public and
    publishable keys and metadata labels (token_count, auth_method,
    password_policy, secret_name) are not secrets.
    """
    low = label.lower()
    segments = _label_segments(label)
    if not segments:
        return False
    if segments[0] in ("public", "publishable") or \
            "publishable" in segments:
        return False
    if segments[-1] in _LABEL_META_SUFFIX and len(segments) > 1:
        return False
    if any(s in _LABEL_KEYWORDS or s.rstrip("s") in _LABEL_KEYWORDS
           for s in segments):
        return True
    if "code" in segments and any(s in _CODE_PREFIX for s in segments):
        return True
    if "phrase" in segments and any(
            s in ("seed", "recovery", "secret") for s in segments):
        return True
    compact = re.sub(r"[_\-.\s]", "", low)
    return any(compact == c or compact.endswith(c)
               for c in _LABEL_CONCAT_SUFFIX)

def find_redactions(text, _depth=0):
    """Return sorted, non-overlapping (start, end, type) spans in the
    ORIGINAL text. Earlier patterns win overlaps; longer span wins ties."""
    # A backslash-newline may be a shell continuation splitting a secret
    # (joined view) or garbage before an unrelated secret (unjoined
    # view). Run both when present; spans map to the original either way.
    views = [_normalise(text)]
    if "\\\n" in text or "\\\r\n" in text:
        views.append(_normalise(text, join_continuations=False))
    cands = []
    for norm, index, ends in views:
        low = norm.lower()
        has_digit = any(c.isdigit() for c in norm[:100000]) or bool(
            re.search(r"\d", norm[100000:]))
        for prio, (typ, rx, triggers) in enumerate(PATTERNS):
            if triggers == "digit":
                if not has_digit:
                    continue
            elif triggers is not None and not any(t in low for t in triggers):
                continue
            for m in rx.finditer(norm):
                start = end = None
                for name in ("v", "v1", "v2", "v3"):
                    if name in rx.groupindex and m.group(name):
                        start, end = m.span(name); break
                if start is None:
                    start, end = m.span()
                value = norm[start:end]
                if typ == "card":
                    digits = re.sub(r"\D", "", value)
                    if not (13 <= len(digits) <= 19 and luhn_ok(digits)):
                        continue
                if re.match(r"[\[\"' ]*REDACTED\d*:", value):
                    continue  # idempotent: never re-redact our own placeholders
                label = m.group("label") if "label" in rx.groupindex \
                    else None
                if label is not None and " " in value and \
                        set(_label_segments(label)) <= {"cookie"}:
                    continue  # "cookie: chocolate chip recipe" is prose
                if label is not None and not _secret_label(label):
                    continue  # monkey=, author=, token_count=, public_key=
                if typ == "kv_secret" and re.search(
                        r"(?i)(?:public|publishable)[_\- ]$",
                        norm[max(0, m.start() - 14):m.start()]):
                    continue  # public_token:/publishable key: is public
                if label is not None and value.isalpha() and \
                        value.islower() and len(value) >= 10:
                    # Plain-word space-separated value: only compound
                    # labels are config here; "secret ingredient" and
                    # "password reset..." prose stays.
                    keypart = norm[m.start():start].lower()
                    if not re.search(r"[:=]|\bis\b", keypart) and \
                            len(_label_segments(label)) < 2 and \
                            len(value) < 14:
                        continue
                if label is not None and len(value) < 4:
                    # Short values only in config syntax (password=ab1)
                    # or as digit codes (cvv: 123); prose first words
                    # after ':'/'is' ("Secret: the meeting") stay.
                    keypart = norm[m.start():start].lower()
                    if "=" not in keypart and "%3d" not in keypart and \
                            not (value.isdigit() and any(
                                s in ("pin", "cvv", "cvc", "cid", "otp",
                                      "code")
                                for s in _label_segments(label))):
                        continue
                if typ == "kv_secret" and value.lower().strip(").,;]}\"'") in (
                        "null", "true", "false", "none", "yes", "no", "enabled",
                        "disabled", "present", "missing", "provided", "empty",
                        "valid", "invalid", "incorrect", "changed", "minimum",
                        "policy", "required", "must", "reset", "expired",
                        "authentication", "field", "manager", "input", "login",
                        "attempt", "attempts", "failed", "failure", "success",
                        "accepted", "rejected", "denied", "granted", "locked",
                        "forgot", "confirmation", "current", "new", "old",
                        "temporary", "visible", "hidden", "entered", "stored",
                        "negotiate", "ntlm", "bearer", "basic", "digest",
                        "hawk", "oauth", "kerberos", "unavailable",
                        "available", "revoked", "rotated", "unchanged",
                        "configured", "unset", "the", "and", "for",
                        "with", "this", "that", "your", "please",
                        "hashed", "encrypted", "plaintext", "visible"):
                    continue
                if typ == "labelled_id" and not any(c.isdigit() for c in value):
                    continue  # "patient id required" is prose, not an ID
                if typ == "basic_auth" and not (
                        any(c.isdigit() for c in value) or
                        (any(c.isupper() for c in value) and
                         any(c.islower() for c in value)) or
                        "+" in value or "/" in value or "=" in value):
                    continue  # "Basic authentication is enabled" is prose
                if typ == "signature" and not (
                        any(c.isdigit() for c in value) and
                        any(c.isalpha() for c in value)):
                    continue  # "signature: pendingverification" is prose
                if typ == "home_address" and not any(
                        c.isdigit() for c in value):
                    continue  # "street address: unknown" is prose
                if typ == "kv_secret" and re.fullmatch(
                        r"(?i)(?:bearer|token|basic) [a-z]+", value):
                    continue  # "Authorization: Bearer instruments"
                if typ in ("bearer_token", "auth_credential") and \
                        value.isalpha() and value.islower():
                    continue  # "Bearer instruments" / "token: development"
                if typ == "kv_secret" and value.isalpha() and \
                        value.islower():
                    # Generic label + colon + plain English word is
                    # prose ("session: authenticated", "cookie:
                    # chocolate"); config syntax (session=..., quoted
                    # values, strong keys) still redacts.
                    keypart = norm[m.start():start].lower()
                    # Generic-label pattern: prose only when the label
                    # is exactly one generic word (session_id: abc and
                    # token_value: abc are config, not prose).
                    exact_generic = label is None or \
                        _label_segments(label) in (
                            ["token"], ["session"], ["cookie"],
                            ["authorization"], ["credential"],
                            ["credentials"])
                    if exact_generic and ":" in keypart and \
                            "=" not in keypart and \
                            not keypart.rstrip().endswith(('"', "'")) and \
                            re.search(r"(?:token|session|cookie|"
                                      r"authorization|credentials?)\b",
                                      keypart) and not re.search(
                                      r"(?:password|passwd|secret|api|"
                                      r"private|pwd|psk)", keypart):
                        continue
                if typ == "crypto_wallet":
                    if value.startswith(("bc1", "ltc1", "tb1", "addr1", "cosmos1")):
                        if not _bech32_ok(value):
                            continue
                    elif value.startswith(("0x", "xprv", "bitcoincash:")) or "sol" in low[max(0, start - 20):start]:
                        pass  # exact-length hex / extended key / labelled solana
                    elif not _base58check_ok(
                            value, _B58_XRP if value.startswith("r") else _B58):
                        continue
                if typ == "iban":
                    # The pattern can swallow a trailing word as its
                    # final group ("...1332 end"); trim separator
                    # segments until the mod-97 checksum validates.
                    while True:
                        compact = value.replace(" ", "").replace(
                            "-", "").upper()
                        rearranged = compact[4:] + compact[:4]
                        numeric = "".join(
                            str(int(c, 36)) for c in rearranged)
                        if 15 <= len(compact) <= 34 and \
                                int(numeric) % 97 == 1:
                            break
                        cut = max(value.rfind(" "), value.rfind("-"))
                        if cut <= 0:
                            break
                        value = value[:cut]
                        end = start + len(value)
                    else:
                        continue
                    if not (15 <= len(compact) <= 34 and
                            int(numeric) % 97 == 1):
                        continue
                if typ == "ipv6":
                    try:
                        ipaddress.IPv6Address(value)
                    except ValueError:
                        continue
                # Map back to original coordinates (span covers any
                # zero-width characters hiding inside it).
                if index is None:
                    o_start, o_end = start, end
                else:
                    o_start, o_end = index[start], ends[end - 1]
                cands.append((o_start, prio, -(o_end - o_start), o_end, typ))
        if _depth < 2:
            cands.extend(_encoded_candidates(norm, index, ends, _depth))
    # Same start: longest span wins (a multiline quoted value must
    # beat its own first line; an unclosed-quote tail must beat the
    # first word). Earlier pattern priority breaks remaining ties.
    cands.sort(key=lambda c: (c[0], c[2], c[1]))
    chosen, occupied_until = [], -1
    for start, prio, neglen, end, typ in cands:
        if start >= occupied_until:
            chosen.append((start, end, typ)); occupied_until = end
    return chosen

def sha(s):
    return hashlib.sha256(s.encode("utf-8", "surrogatepass")).hexdigest()

def _placeholder_tag(text):
    """Pick a placeholder tag absent from the input.

    Normally "REDACTED". If the log already contains placeholder-shaped
    text ("[REDACTED:email#0]"), escalate to REDACTED2, REDACTED3, ...
    so our placeholders can never collide with pre-existing text and
    verify() can count them exactly. The tag is recorded in the
    receipt and bound into its head hash.
    """
    n = 1
    while True:
        tag = "REDACTED" if n == 1 else f"REDACTED{n}"
        if f"[{tag}:" not in text:
            return tag
        n += 1

def _head(prev, input_sha256, output_sha256, count, tag):
    """Receipt head (v2): binds EVERY top-level field, not just the
    entry chain. In v1, mutating input_sha256 went undetected because
    nothing hashed it; here any field edit breaks the head."""
    return sha(":".join([prev, input_sha256, output_sha256,
                         str(count), tag]))

def redact(text):
    """Return (redacted_text, receipt). Receipt values are hashes only,
    never the removed secrets, so the receipt is safe to share."""
    spans = find_redactions(text)
    tag = _placeholder_tag(text)
    newlines = [m.start() for m in re.finditer("\n", text)]
    out, last, entries, prev = [], 0, [], "0" * 64
    for i, (start, end, typ) in enumerate(spans):
        value = text[start:end]
        line_idx = bisect.bisect_left(newlines, start)
        line = line_idx + 1
        col = start - (newlines[line_idx - 1] if line_idx else -1)
        entry = {"i": i, "type": typ, "line": line, "col": col,
                 "len": len(value), "value_sha256": sha(value), "prev": prev}
        entry["chain"] = sha(json.dumps(entry, sort_keys=True))
        prev = entry["chain"]; entries.append(entry)
        out.append(text[last:start])
        out.append(f"[{tag}:{typ}#{i}]"); last = end
    out.append(text[last:])
    redacted = "".join(out)
    input_sha, output_sha = sha(text), sha(redacted)
    receipt = {"tool": "proofline", "version": 2, "count": len(entries),
               "placeholder_tag": tag,
               "input_sha256": input_sha, "output_sha256": output_sha,
               "entries": entries,
               "head": _head(prev, input_sha, output_sha,
                             len(entries), tag)}
    return redacted, receipt

_ENTRY_KEYS = {"i", "type", "line", "col", "len", "value_sha256", "prev", "chain"}
# v1 receipts (no placeholder_tag, head = last chain) still verify
# read-only; v2 is what redact() emits. v1's known weakness -- an
# edited input_sha256 is undetectable -- is documented in the README.
_RECEIPT_KEYS = {
    1: {"tool", "version", "count", "input_sha256",
        "output_sha256", "entries", "head"},
    2: {"tool", "version", "count", "placeholder_tag", "input_sha256",
        "output_sha256", "entries", "head"},
}
_HEX64 = re.compile(r"[0-9a-f]{64}\Z")
_KNOWN_TYPES = {typ for typ, _rx, _tr in PATTERNS} | {"encoded_secret"}

def _is_int(x):
    return isinstance(x, int) and not isinstance(x, bool)

def verify(redacted, receipt):
    """Check receipt integrity against the redacted text. Returns (ok, reason).
    Malformed receipts fail cleanly; they never raise. The schema is
    strict: unknown keys, wrong types, or a placeholder count that does
    not match the entries exactly all fail. Note what this cannot do:
    with no signing key, anyone can forge a self-consistent
    output+receipt pair from scratch -- verify proves the pair was not
    altered after redaction, not who produced it."""
    if not isinstance(redacted, str) or not isinstance(receipt, dict) \
            or receipt.get("tool") != "proofline" \
            or not _is_int(receipt.get("version")) \
            or receipt.get("version") not in _RECEIPT_KEYS \
            or set(receipt) != _RECEIPT_KEYS[receipt["version"]] \
            or not _is_int(receipt.get("count")) \
            or not isinstance(receipt.get("entries"), list) \
            or not all(isinstance(receipt.get(k), str) and
                       _HEX64.match(receipt[k])
                       for k in ("input_sha256", "output_sha256", "head")):
        return False, "malformed receipt"
    tag = receipt.get("placeholder_tag", "REDACTED")
    if not isinstance(tag, str) or not re.fullmatch(r"REDACTED\d*", tag):
        return False, "malformed receipt: bad placeholder_tag"
    if receipt["output_sha256"] != sha(redacted):
        return False, "output hash mismatch: redacted text was altered"
    found = re.findall(r"\[" + tag + r":([a-z0-9_]+)#(\d+)\]", redacted)
    placeholders = collections.Counter(
        f"[{tag}:{t}#{i}]" for t, i in found)
    if sum(placeholders.values()) != len(receipt["entries"]):
        return False, "placeholder count does not match receipt entries"
    if [(t, int(i)) for t, i in found] != [
            (e.get("type"), e.get("i")) if isinstance(e, dict)
            else (None, None) for e in receipt["entries"]]:
        return False, "placeholder order does not match receipt entries"
    prev = "0" * 64
    for i, e in enumerate(receipt["entries"]):
        if not isinstance(e, dict) or set(e) != _ENTRY_KEYS \
                or not all(_is_int(e[k]) for k in ("i", "line", "col", "len")) \
                or e["line"] < 1 or e["col"] < 1 or e["len"] < 1 \
                or not isinstance(e["type"], str) \
                or e["type"] not in _KNOWN_TYPES \
                or not all(isinstance(e[k], str) and _HEX64.match(e[k])
                           for k in ("value_sha256", "prev", "chain")):
            return False, f"entry {i} malformed"
        if e["i"] != i or e["prev"] != prev:
            return False, f"chain broken at entry {i}"
        body = {k: e[k] for k in ("i", "type", "line", "col", "len", "value_sha256", "prev")}
        if sha(json.dumps(body, sort_keys=True)) != e["chain"]:
            return False, f"entry {i} was altered"
        if placeholders[f"[{tag}:{e['type']}#{i}]"] != 1:
            return False, f"placeholder for entry {i} missing or duplicated"
        prev = e["chain"]
    if receipt["count"] != len(receipt["entries"]):
        return False, "receipt head/count mismatch"
    expected_head = prev if receipt["version"] == 1 else _head(
        prev, receipt["input_sha256"], receipt["output_sha256"],
        receipt["count"], tag)
    if receipt["head"] != expected_head:
        return False, "receipt head mismatch: a receipt field was altered"
    return True, f"ok: {receipt['count']} redactions, chain intact"

class _CliError(Exception):
    """User-facing CLI failure: message to stderr, exit 1, no traceback."""

def _read_bytes(path, what):
    if path == "-":
        return sys.stdin.buffer.read()
    try:
        with open(path, "rb") as f:
            return f.read()
    except OSError as exc:
        raise _CliError(f"cannot read {what} '{path}': {exc.strerror or exc}")

def _load_receipt(path):
    raw = _read_bytes(path, "receipt")
    def no_duplicates(pairs):
        obj = {}
        for k, v in pairs:
            if k in obj:
                raise ValueError(f"duplicate key {k!r}")
            obj[k] = v
        return obj
    try:
        return json.loads(raw.decode("utf-8", "surrogateescape"),
                          object_pairs_hook=no_duplicates)
    except ValueError as exc:
        where = "stdin" if path == "-" else f"'{path}'"
        raise _CliError(f"receipt {where} is not valid JSON: {exc}")

def _same_path(a, b):
    if a == "-" or b == "-":
        return False
    if os.path.realpath(a) == os.path.realpath(b):
        return True
    try:  # hardlink: different names, same inode, still a clobber
        return os.path.samefile(a, b)
    except OSError:
        return False

def main(argv=None):
    p = argparse.ArgumentParser(
        prog="proofline", description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""examples:
  proofline.py redact app.log --receipt r.json > safe.log
  cat app.log | proofline.py redact - --receipt r.json > safe.log
  proofline.py verify safe.log r.json
  proofline.py verify - r.json < safe.log

Exit codes: 0 ok, 1 verification/input failure, 2 usage error.""")
    p.add_argument("--version", action="version", version="proofline 1.6")
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser(
        "redact", help="redact a log file (or stdin with -)",
        description="Redact secrets/PII; write a hash-chained receipt "
                    "proving what was removed (hashes only, never values).",
        epilog="example: proofline.py redact app.log -o safe.log "
               "--receipt r.json")
    r.add_argument("input", help="log file to redact, or '-' for stdin")
    r.add_argument("-o", "--output", default="-",
                   help="redacted output file (default: stdout)")
    r.add_argument("--receipt", default="receipt.json",
                   help="receipt JSON path ('-' = stderr, default receipt.json)")
    v = sub.add_parser(
        "verify", help="verify redacted output against its receipt",
        description="Recompute every hash: output, entry chain, and the "
                    "receipt head binding all fields. Fails loudly "
                    "(stderr, exit 1) on any alteration.",
        epilog="example: proofline.py verify safe.log r.json")
    v.add_argument("redacted", help="redacted log file, or '-' for stdin")
    v.add_argument("receipt", help="receipt JSON path (or '-' for stdin)")
    a = p.parse_args(argv)
    try:
        if a.cmd == "redact":
            # Refuse to clobber: output/receipt must not overwrite the
            # input or each other.
            for x, y, what in ((a.output, a.input, "output"),
                               (a.receipt, a.input, "receipt"),
                               (a.output, a.receipt, "output/receipt")):
                if _same_path(x, y):
                    raise _CliError(
                        f"{what} path '{x}' would overwrite '{y}'; "
                        "choose a different path")
            text = _read_bytes(a.input, "input").decode(
                "utf-8", "surrogateescape")
            redacted, receipt = redact(text)
            data = redacted.encode("utf-8", "surrogateescape")
            if a.output == "-":
                sys.stdout.buffer.write(data); sys.stdout.buffer.flush()
            else:
                try:
                    with open(a.output, "wb") as f:
                        f.write(data)
                except OSError as exc:
                    raise _CliError(f"cannot write output '{a.output}': "
                                    f"{exc.strerror or exc}")
            if a.receipt == "-":
                print(json.dumps(receipt, indent=2), file=sys.stderr)
            else:
                try:
                    with open(a.receipt, "w") as f:
                        json.dump(receipt, f, indent=2)
                except OSError as exc:
                    raise _CliError(f"cannot write receipt '{a.receipt}': "
                                    f"{exc.strerror or exc}")
                print(f"proofline: {receipt['count']} redactions, "
                      f"receipt -> {a.receipt}", file=sys.stderr)
            return 0
        if a.redacted == "-" and a.receipt == "-":
            raise _CliError("redacted and receipt cannot both be stdin; "
                            "pass one as a file")
        redacted = _read_bytes(a.redacted, "redacted log").decode(
            "utf-8", "surrogateescape")
        receipt = _load_receipt(a.receipt)
    except _CliError as exc:
        print(f"proofline: {exc}", file=sys.stderr)
        return 1
    except BrokenPipeError:
        return 1
    ok, reason = verify(redacted, receipt)
    try:
        print(reason, file=sys.stdout if ok else sys.stderr)
    except BrokenPipeError:
        return 1
    return 0 if ok else 1

if __name__ == "__main__":
    sys.exit(main())
