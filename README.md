# Proofline

**A log redactor that proves what it removed.**

Feed it messy logs. It redacts secrets and PII, and emits a
**hash-chained receipt**: for every redaction, its type, line, column,
and a SHA-256 of the removed value — never the value itself. Anyone
can verify the receipt against the redacted log and confirm neither
was altered after the fact. Redaction you can audit.

**[Live demo](demo.html)** · **15,175 tests** · Test: `python3 -m unittest discover -s tests -v`

**Discipline:** Precision (Code Olympics Winter Championship, Dec 18–21, 2026)
**Team:** bored penguien — Treyvon Pattillo (solo)
**Requirements:** Python 3.8+, standard library only, no install step.

## 30-second demo

```bash
python3 proofline.py redact examples/demo.log --receipt receipt.json > safe.log
cat safe.log
# 2026-12-18 INFO user [REDACTED:email#0] password=[REDACTED:kv_secret#1] card [REDACTED:card#2]
# 2026-12-18 INFO normal log line status=200 req=550e8400-e29b-41d4-a716-446655440000
# 2026-12-18 WARN Authorization: [REDACTED:kv_secret#3]
python3 proofline.py verify safe.log receipt.json
# ok: 4 redactions, chain intact
```

Now tamper: edit one character of `safe.log`, delete a receipt entry,
or change any receipt field — `verify` fails loudly on stderr with the
reason and exit code 1. Wrong input (missing file, malformed receipt
JSON, duplicate JSON keys) also fails cleanly, naming the file. No
tracebacks, ever.

## Test (one command)

```bash
python3 -m unittest discover -s tests -v
```

15,175 tests: unit, thirteen hostile-input batteries (battery 10
is 3,620 generated matrix cases, battery 11 adds 2,675 format/label
cases, battery 12 adds 5,250, and battery 13 adds 3,453: encoded
layers, unicode smuggling, log formats, credential URIs, CLI forms,
international PII, receipt forgery, provider shapes, false-positive
prose and performance traps), and seeded property / mutation
fuzzing. Every claim in this README is backed by a test named
in the edge-case table below.

## CLI reference

```bash
proofline.py redact INPUT [-o OUTPUT] [--receipt PATH]
proofline.py verify REDACTED RECEIPT
proofline.py --help | redact --help | verify --help | --version
```

- `INPUT` / `REDACTED` / `RECEIPT` accept `-` for stdin (verify: not
  both at once). Redacted output defaults to stdout, so piping works:
  `cat app.log | proofline.py redact - --receipt r.json > safe.log`,
  then `proofline.py verify - r.json < safe.log`.
- `--receipt -` writes the receipt JSON to stderr, keeping stdout a
  clean pipe. The redaction count summary also goes to stderr.
- Output/receipt paths that would overwrite the input (or each other)
  are refused, not clobbered.
- **Exit codes:** `0` ok · `1` verification or input failure (reason on
  stderr) · `2` usage error (argparse).

## How the receipt works

```json
{
  "tool": "proofline", "version": 2, "count": 4,
  "placeholder_tag": "REDACTED",
  "input_sha256": "74369f58…", "output_sha256": "ac110ac9…",
  "entries": [
    {"i": 0, "type": "email", "line": 1, "col": 22, "len": 15,
     "value_sha256": "5ff860bf…", "prev": "0000…", "chain": "02d359ef…"}
  ],
  "head": "944d4be1…"
}
```

- Each entry's `chain` hashes the entry plus the previous entry's
  chain, so dropping, reordering, or editing an entry breaks verify.
- `head` hashes the final chain **together with** `input_sha256`,
  `output_sha256`, `count`, and `placeholder_tag` — mutating *any*
  receipt field is detected (battery v7 mutation-fuzzes 300 receipt
  byte-flips; none forge, none raise). Version 1 receipts still verify
  read-only, with their known weakness: v1 did not bind
  `input_sha256`.
- Placeholders are `[REDACTED:type#n]` and map 1:1 to entries. If the
  input already contains placeholder-shaped text, the tag escalates
  (`REDACTED2`, …) and is recorded as `placeholder_tag`, so
  pre-existing text can never collide with real placeholders and
  re-redacting redacted output is byte-identical and self-verifies.
- Receipts contain hashes only, so a receipt is safe to hand to an
  auditor. What verify **cannot** do: there is no signing key, so
  anyone can forge a self-consistent output+receipt pair from scratch.
  Verify proves the pair was not altered *after* redaction, not who
  produced it. Proving the input hash likewise needs the original.

## What it catches

- **Keys & tokens:** private-key blocks (incl. PGP, truncated),
  AWS/Azure/GCP cloud keys (AccountKey, SAS `sig=`, presigned-URL
  signatures, `private_key_id`, `ya29.` OAuth), 20+ prefixed provider
  tokens (GitHub, Slack, Stripe, Google, npm, OpenAI, Anthropic,
  Telegram, Discord, SendGrid, GitLab, HuggingFace, Shopify, Twilio,
  DigitalOcean, Notion, Docker, PyPI, Mailgun, Facebook, Linear,
  Supabase, Groq, xAI, Cloudflare `cfk_`/`cfut_`/`cfat_`, Resend,
  Square (incl. `sq0csp-`), Flutterwave, Perplexity, Databricks, Vercel, age secret
  keys, Ansible Vault), Slack/Discord webhook URLs (secret whole),
  any Authorization scheme (Negotiate/NTLM/AWS4 + `Signature=`),
  session cookie names (`PHPSESSID`, `connect.sid`), custom
  `X-*-Token/Key/Auth` headers, WireGuard `PresharedKey`/`psk=`,
  token-only URL userinfo (`https://<token>@host/`), the generic `slug_live_...`/`slug_prod_...`
  convention (publishable `pk_`/`sb_publishable_` keys are public
  by design and stay), JWTs and 5-part JWEs, Bearer/Token/Basic/
  Digest auth, OAuth callback `code=`, password hashes
  (bcrypt/argon2/crypt/htpasswd), Cloudflare/Heroku labelled values.
- **Generic secret labels:** any label whose segments name a secret
  (`db_password`, `session_secret`, `auth_code`, `masterKey`,
  `api key`, `clientsecret`, plurals, `salt`, `totp`, `jwt`) with
  `=`, `:`, or `is` — segment-aware, so `monkey=`, `keyboard=`,
  `author=`, `token_count=`, `auth_method=`, `password_policy=` and
  `public_key=` stay byte-identical.
- **Labelled secrets:** `api_key=` / `password=` / `secret=` pairs —
  quoted values with spaces, multi-word passphrases, `secret is …`,
  XML tags, cookies, URL query/fragment, URL-encoded separators,
  split-line values (next line, YAML block scalar, anchor/tag,
  backslash continuation), `password=Bearer …` as one secret. URL and
  CLI credentials (`curl -u`, `mysql -p`, `sshpass -p`, `redis-cli -a`,
  `docker login -p`; `docker run -p 8080:80` stays), netrc and
  `.pgpass` files, short config values (`password=ab1`), unclosed
  quoted values redacted to end of line (no tail leak).
- **PII:** emails (incl. `bob [at] example [dot] com`), SSNs,
  Luhn-valid cards, mod-97-valid IBANs, phones (US + international),
  labelled DOB / bank routing / IDs (passport, driver licence, MRN,
  patient/member/policy, national insurance, NHS, SIN, Aadhaar, EIN,
  bank account, VIN, IMEI), OTP/recovery codes, labelled CVV/PIN, labelled coordinates,
  home/mailing/street address, full name, sort code, tax ID,
  abbreviated-month DOB, dashed IBAN, unicode emails, IPv4/IPv6.
- **Crypto:** BTC/LTC bech32 + base58check, ETH, XRP, DOGE, labelled
  Solana, xprv/WIF, labelled seed phrases — checksum-validated, so
  random base58/bech32 strings and public tx hashes stay.
- **Formats:** YAML, TOML, INI/properties, env/`export`, Dockerfile
  `ENV`, Kubernetes Secret YAML, Terraform defaults, HTML password
  inputs, netrc, connection strings, Kubernetes env name/value
  pairs, triple-quoted values; JSON lines, logfmt, syslog,
  nginx/apache, Java/Go/Node stack traces.
- **Encoded layers:** a base64/hex blob whose decoded form contains a
  secret is redacted whole (double-encoding and MIME-wrapped
  multi-line base64 included); benign blobs
  (images, SHA/checksum hex) are kept.
- **Smuggling:** zero-width characters, Cyrillic homoglyphs, fullwidth
  forms, bidi/RTL controls, combining accents, control characters,
  ANSI escapes, HTML entities (`pass&#119;ord=`), string escapes
  (`pass\u0077ord=`) and shell continuations cannot hide a key name —
  detection runs on a normalised view mapped back to original spans,
  so hashes always cover the original bytes.
- **Left alone on purpose:** checksum-invalid cards/IBANs and ordinary
  log lines (timestamps, git SHAs, UUIDs, MACs, versions, order
  numbers, policy prose) — normal/ambiguous corpora tests prove
  byte-identical output. Overlapping matches resolve to one redaction.

## Edge cases, named

| Case | Behaviour | Test |
| --- | --- | --- |
| Empty / clean input | Unchanged, count 0, verify ok | test_proofline |
| Invalid UTF-8, ANSI codes | Survives round-trip (surrogateescape) | test_hostile |
| Quoted secret with spaces / escaped quotes | Whole value redacted, no tail leak | test_hostile |
| Multi-word passphrase | Redacted to end of line; policy prose kept | test_hostile4 |
| Zero-width / homoglyph / fullwidth key names | Normalised view, hashes cover original bytes | test_hostile |
| Truncated private key (no END) | Header + base64 body redacted, no quadratic scan | test_hostile3 |
| 2,000 BEGIN headers, no END | Tempered regex, no hang | test_hostile |
| Checksum-invalid card / IBAN | Kept (not a real number) | test_hostile3 |
| Normal log corpus (15 lines) | Byte-identical output | test_hostile4 |
| Malformed / tampered receipt | Clean failure, reason given, exit 1 | test_hostile4 |
| Receipt entry dropped / reordered | Chain breaks, verify fails | test_hostile4 |
| Arbitrary garbage (30 seeded fuzz corpora) | Never crashes; deterministic, idempotent, self-verifies; any 1-char tamper fails | test_properties |
| Re-redacting redacted output | Byte-identical, second receipt verifies | test_properties, test_hostile7 |
| Large file | 2.7 MB normal log ~3 s; 40,000 redactions ~3 s (measured Dec 18, trigger-gated patterns + normalise fast path) | test_hostile5 |
| Cloud / provider / crypto breadth | Azure/GCP keys, 20+ provider prefixes, checksum-validated wallets | test_hostile5 |
| Labelled PII vs prose | `patient id: P-987654` redacted; `patient id required` kept | test_hostile5 |
| Ambiguous corpus | tx hashes, ssh public keys, meeting codes, lat/lon log lines kept | test_hostile5 |
| Split-line labelled secret | Value on next line, YAML block scalar, anchor/tag, backslash continuation all redacted | test_hostile6 |
| Encoded secret | Base64/hex (incl. double-base64, k8s Secret data) redacted; benign image/hash blobs kept | test_hostile6 |
| Config formats | YAML/TOML/INI/env/Dockerfile/k8s/Terraform/HTML/netrc covered; benign config corpus byte-identical | test_hostile6 |
| Log formats | JSON lines, logfmt, syslog, nginx, stack traces; `using password: YES` kept as prose | test_hostile6 |
| Unicode smuggling | Bidi overrides, format controls, combining accents, NUL, ANSI escapes normalised for detection | test_hostile6 |
| Receipt strictness | Unknown keys, wrong types, placeholder-count mismatch, duplicate JSON keys all fail; verify never raises | test_hostile6, test_hostile7 |
| Placeholder collision | Pre-existing `[REDACTED:…]` text untouched; tag escalates, self-verify holds | test_hostile7 |
| Receipt forgery | Every field mutation + 300 byte-flip fuzz cases fail; head binds all fields | test_hostile7 |
| Overlapping secrets | `password=Bearer …` one redaction; URL/JWT/kv overlaps leak nothing | test_hostile7 |
| Order independence | Shuffling log lines yields the same redaction set; deterministic | test_hostile7 |
| New provider prefixes / publishable kept | Cloudflare/Supabase-secret/Resend/Square/age/Ansible shapes redacted; `pk_live_`, `sb_publishable_`, age public keys kept; generic `slug_live_` caught, ordinary env IDs kept | test_hostile8 |
| Labelled short codes | `cvv: 123`, `PIN: 9876`, `OTP is ...`, `seed: ...`, `SSHPASS=`, k8s name/value pair redacted; label prose kept | test_hostile8 |
| Encoded key names / lowercase IBAN | HTML-entity and unicode/hex escapes normalised; lowercase IBAN mod-97 validated | test_hostile8 |
| Webhooks / auth schemes / session cookies | Slack+Discord webhook URLs whole, Negotiate/NTLM/AWS4 `Signature=`, `PHPSESSID`/`connect.sid`, `X-*-Auth` headers, WireGuard PSK, docker-login vs docker-run port | test_hostile9 |
| Prose vs config | `session: authenticated`, `Bearer instruments`, profile URLs kept; `session=authenticated`, real Bearer tokens redacted | test_hostile9 |
| Receipt order / symlink clobber | Swapped placeholders and unknown entry types fail verify; output symlink to input refused, input untouched | test_hostile9 |
| Generic labels / matrix | 75 secret labels x 5 separators x 6 value shapes, 33 config formats x 12 labels, PII + false-positive + tamper matrices; lookalikes (`monkey=`, `author=`) and metadata (`token_count=`) kept, IBAN trailing-word swallow fixed | test_hostile10 |
| Format matrix / tails | 40 formats x 20 labels x 3 values (URL query/fragment, headers, JSON nested/array, env, connection strings incl. `@` in URL password, CLI, XML, YAML/TOML/INI, bracket labels, double-encoded separators, base64/hex labelled); multi-word tail after `is`/`:` for any secret label; ambiguous labels (`refresh=`, `access=`, `sid=`) redact only secret-looking values; leet labels (`passw0rd=`); array-placeholder idempotence | test_hostile11 |
| Expanded matrix past 10k | Battery 12: 5,250 generated cases (format/label/value + label/separator/value matrices, PII variants, metadata/prose/normal-log false positives, 228 receipt-tamper mutations, 200 multi-secret lines); each case asserts gone/kept + receipt verifies + idempotent | test_hostile12 |
| Encoded/unicode/log/CLI matrix | Battery 13: 3,453 cases (base64/hex/double/URL/MIME-wrapped labelled secrets, zero-width/homoglyph/fullwidth labels, syslog/apache/logfmt/CEF/GELF, credential URIs, CLI forms, intl phones, lat/lon pairs, IPv6, receipt forgery, provider shapes, performance traps); XML CDATA, GELF `_label`, TOML inline-table and narrow-wrapped base64 leaks fixed; MACs/normal logs kept | test_hostile13 |
| Judge CLI | `--help` examples/exit codes, stderr failures naming the file, same-path clobber refused, stdin/stdout piping | test_hostile7 |

## Known limitations (deliberate tradeoffs)

- Generic high-entropy / base64 / hex blobs are **not** flagged: in
  Precision, false positives on normal logs cost as much as leaks, and
  unlabelled blobs are usually SHAs, UUIDs or request IDs.
- Secrets split across lines without quotes or a label, and fully
  obfuscated values (`p a s s w o r d`), are missed. Labelled
  split-line values (next line, YAML block, continuation) are caught.
- Encoded blobs are only flagged when the decoded form contains a
  recognisable secret; base64 of a bare unlabelled secret, triple
  encoding, and single blobs over 2 MB are missed.
- A plain lowercase English word after a generic label or Bearer
  (`session: authenticated`, `Bearer instruments`) is kept as prose;
  config syntax (`session=...`, quoted, mixed/digit tokens) redacts.
- Unlabelled Solana addresses and unlabelled lat/lon pairs are kept
  (indistinguishable from ordinary IDs / map log lines); labelled
  forms are redacted.
- No signing key: anyone can forge a self-consistent pair from
  scratch (see "How the receipt works"). The receipt proves
  non-alteration after redaction, not authorship.
- Version 1 receipts verify read-only; v1 did not bind
  `input_sha256`, so that one field could be edited undetected in a
  v1 receipt. New receipts are v2.

## Design decisions

- **Receipts never contain values** — only hashes, so the receipt
  itself is safe to share with auditors.
- **Hash chain + bound head** — each entry hashes the previous
  entry's chain value, and the head hashes every top-level field, so
  dropping, reordering, or editing anything breaks verification.
- **Collision-proof placeholders** — the tag escalates past any
  placeholder-shaped text already in the log.
- **Stdlib only, hostile-input first** — one file, no dependencies,
  detection on a normalised view mapped back to original spans.
  Test files: `tests/test_proofline.py`, `tests/test_hostile.py`,
  `tests/test_hostile3.py`, `tests/test_hostile4.py`,
  `tests/test_properties.py`, `tests/test_hostile5.py`,
  `tests/test_hostile6.py`, `tests/test_hostile7.py`,
  `tests/test_hostile8.py`, `tests/test_hostile9.py`,
  `tests/test_hostile10.py`. All fixture
  secrets are dummy values invented for the tests; no real
  credentials are in this repository.

## AI use disclosure

Built with AI assistance (Muse) during the event window, per event rules:
detector patterns, receipt-chain design, and the hostile-input test
battery were drafted with AI help and reviewed/tested by the author, who
can explain the code. No project code was written before kickoff
(Dec 18, 18:00 UTC); planning notes predate it, code does not.
