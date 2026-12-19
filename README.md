# Proofline

A log redactor that proves what it removed. Feed it messy logs; it redacts
secrets and PII and emits a **hash-chained receipt** — for every redaction,
its type, line, column, and a SHA-256 of the removed value (never the value
itself). Anyone can verify the chain and confirm the receipt and the redacted
log were not altered after the fact. Redaction you can audit.

**Discipline:** Precision (Code Olympics Winter Championship, Dec 18–21, 2026)
**Team:** bored penguien — Treyvon Pattillo (solo)

## Run

```bash
python3 proofline.py redact app.log --receipt receipt.json > safe.log
python3 proofline.py verify safe.log receipt.json
```

## Test (one command)

```bash
python3 -m unittest discover -s tests -v
```

## What it catches

Private-key blocks (incl. PGP and truncated blocks), AWS access keys,
prefixed provider tokens (GitHub, Slack, Stripe, Google, npm, OpenAI),
JWTs, Bearer/Token/Basic auth, `api_key=` / `password=` / `secret=` style
pairs (quoted values with spaces, XML tags, cookies, URL query/fragment,
URL-encoded separators), URL and CLI credentials (`curl -u`, `mysql -p`),
emails, SSNs, Luhn-valid card numbers, mod-97-valid IBANs, phone numbers,
IPv4/IPv6. Checksum-invalid cards/IBANs and ordinary log lines (timestamps,
git SHAs, UUIDs, MACs) are left alone. Zero-width characters, Cyrillic
homoglyphs and fullwidth forms cannot smuggle a key name past detection.
Overlapping matches resolve to one redaction; placeholders are
`[REDACTED:type#n]` and map 1:1 to receipt entries.

## Design decisions

- **Receipts never contain values** — only hashes, so the receipt itself is
  safe to share with auditors.
- **Hash chain** — each entry hashes the previous entry's chain value, so
  dropping, reordering, or editing an entry breaks verification.
- **Stdlib only, hostile-input first** — invalid UTF-8 survives round-trip
  (surrogateescape), ANSI codes, Unicode, huge lines, and empty input are
  covered in the test suite (55 tests: `tests/test_proofline.py`,
`tests/test_hostile.py`, `tests/test_hostile3.py`). Malformed receipts
fail verification cleanly instead of crashing it.

## AI use disclosure

Built with AI assistance (Muse) during the event window, per event rules:
detector patterns, receipt-chain design, and the hostile-input test battery
were drafted with AI help and reviewed/tested by the author, who can explain
the code. No project code was written before kickoff (Dec 18, 18:00 UTC);
planning notes predate it, code does not.
