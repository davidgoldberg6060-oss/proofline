# Proofline

A log redactor that proves what it removed. Feed it messy logs; it redacts
secrets and PII and emits a **hash-chained receipt** — for every redaction,
its type, line, column, and a SHA-256 of the removed value (never the value
itself). Anyone can verify the chain and confirm the receipt and the redacted
log were not altered after the fact. Redaction you can audit.

**Discipline:** Precision (Code Olympics Winter Championship, Dec 18–21, 2026)
**Team:** bored penguien — Treyvon Pattillo (solo)

## 30-second demo

```bash
python3 proofline.py redact examples/demo.log --receipt receipt.json > safe.log
cat safe.log
python3 proofline.py verify safe.log receipt.json
# ok: 4 redactions, chain intact
```

Tamper with `safe.log` or delete a receipt entry and `verify` fails loudly
with the reason and a non-zero exit code. Wrong input (missing file,
malformed receipt JSON) also fails cleanly — no tracebacks.

## Test (one command)

```bash
python3 -m unittest discover -s tests -v
```

73 tests, stdlib only, no install step. Python 3.8+.

## What it catches

Private-key blocks (incl. PGP and truncated blocks), AWS access keys
(incl. lowercased), prefixed provider tokens (GitHub, Slack, Stripe,
Google, npm, OpenAI), JWTs, Bearer/Token/Basic/Digest auth,
`api_key=` / `password=` / `secret=` style pairs (quoted values with
spaces, multi-word passphrases, `secret is …`, XML tags, cookies, URL
query/fragment, URL-encoded separators), URL and CLI credentials
(`curl -u`, `mysql -p`, `sshpass -p`), emails (incl. `bob [at] example
[dot] com`), SSNs, Luhn-valid card numbers, mod-97-valid IBANs, phone
numbers (US + international), labelled dates of birth and bank routing
numbers, IPv4/IPv6. Checksum-invalid cards/IBANs and ordinary log lines
(timestamps, git SHAs, UUIDs, MACs, versions, order numbers, policy
prose) are left alone — a normal-log corpus test proves it. Zero-width
characters, Cyrillic homoglyphs and fullwidth forms cannot smuggle a key
name past detection. Overlapping matches resolve to one redaction;
placeholders are `[REDACTED:type#n]` and map 1:1 to receipt entries.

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
| Large file | 2.24 MB, 40,000 redactions: redact 6.6 s, verify 0.65 s (measured) | manual, Dec 18 |

## Known limitations (deliberate tradeoffs)

- Generic high-entropy / base64 / hex blobs are **not** flagged: in
  Precision, false positives on normal logs cost as much as leaks, and
  unlabelled blobs are usually SHAs, UUIDs or request IDs.
- Secrets split across lines without quotes or a label, and fully
  obfuscated values (`p a s s w o r d`), are missed.
- A pre-existing `[REDACTED:…]` placeholder in the original log is
  indistinguishable from a real one; the output hash still catches
  tampering after redaction.
- The receipt proves the redacted output and the redaction list were not
  altered; proving the *input* hash needs the original file.

## Design decisions

- **Receipts never contain values** — only hashes, so the receipt itself
  is safe to share with auditors.
- **Hash chain** — each entry hashes the previous entry's chain value, so
  dropping, reordering, or editing an entry breaks verification.
- **Stdlib only, hostile-input first** — detection runs on a normalised
  view mapped back to original spans, so hashes always cover the
  original bytes. Test files: `tests/test_proofline.py`,
  `tests/test_hostile.py`, `tests/test_hostile3.py`,
  `tests/test_hostile4.py`. All fixture secrets are dummy values invented
  for the tests; no real credentials are in this repository.

## AI use disclosure

Built with AI assistance (Muse) during the event window, per event rules:
detector patterns, receipt-chain design, and the hostile-input test
battery were drafted with AI help and reviewed/tested by the author, who
can explain the code. No project code was written before kickoff
(Dec 18, 18:00 UTC); planning notes predate it, code does not.
