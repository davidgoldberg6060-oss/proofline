#!/usr/bin/env python3
"""Proofline — a log redactor that proves what it removed.

Redacts secrets/PII from messy logs and emits a hash-chained receipt:
for every redaction, its type, line, column, and a SHA-256 of the removed
value (never the value). Anyone can verify the chain and confirm the
receipt was not altered after the fact.

Stdlib only. AI assistance disclosed in README.md.
"""
import argparse, bisect, hashlib, ipaddress, json, re, sys

_STRONG_KEYS = (r"aws[_-]?secret[_-]?access[_-]?key|secret[_-]?access[_-]?key|"
                r"api[_-]?key|apikey|access[_-]?token|auth[_-]?token|"
                r"refresh[_-]?token|id[_-]?token|client[_-]?secret|"
                r"private[_-]?key|password|passwd|passphrase|secret|pwd")
_GENERIC_KEYS = r"token|session(?:[_-]?id)?|cookie|authorization|credentials?"
# Value: double-quoted (escapes honoured, spaces kept), single-quoted
# (may span lines), or bare token. Groups v1/v2/v3; first hit wins.
_VALUE = r"""(?:"(?P<v1>(?:\\.|[^"\\]){4,})"|'(?P<v2>[^']{4,})'|["']?(?P<v3>[^\s"',;}\]]{4,}))"""

PATTERNS = [
    # (type, regex with the secret in a 'v*' group if present, else whole match)
    # Tempered body: a BEGIN with no END cannot make this scan the whole file.
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----(?:(?!-----BEGIN).)*?-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----", re.S)),
    # Truncated block: header + base64 body lines, END marker lost.
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----[ \t]*\r?\n(?:[A-Za-z0-9+/=]{16,}[ \t]*\r?\n?)+")),
    ("aws_key", re.compile(r"\b(?i:AKIA|ASIA)(?=[0-9A-Za-z]*\d)[0-9A-Za-z]{16}\b")),
    # Multi-word passphrase after an explicit password/passphrase label:
    # redact to end of line unless it reads as policy prose.
    ("kv_secret", re.compile(r"(?i)\b(?:password|passphrase)\s*[:=]\s*(?P<v>(?!(?:minimum|must|required|policy)\b)[A-Za-z]+(?: [A-Za-z]+){2,})\s*$", re.M)),
    ("kv_secret", re.compile(r"(?i)\b(?:" + _STRONG_KEYS + r")\s+is\s+(?P<v>[^\s]{4,})")),
    ("digest_response", re.compile(r"(?i)\bresponse\s*=\s*\"(?P<v>[0-9a-f]{16,})\"")),
    ("cli_credential", re.compile(r"(?i)\bsshpass\s+-p\s+(?P<v>[^\s]{4,})")),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+\s*(?:\[at\]|\(at\)|\{at\})\s*[A-Za-z0-9.-]+\s*(?:\[dot\]|\(dot\)|\{dot\}|\.)\s*[A-Za-z]{2,}\b", re.I)),
    ("dob", re.compile(r"(?i)\b(?:dob|date[_ ]of[_ ]birth)\s*[:=]?\s*(?P<v>\d{1,4}[-/]\d{1,2}[-/]\d{1,4})")),
    ("bank_routing", re.compile(r"(?i)\b(?:routing(?:[_ ]number)?|aba)\s*[:=#]?\s*(?P<v>\d{9})\b")),
    ("provider_token", re.compile(
        r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{20,}|"
        r"xox[baprs]-[A-Za-z0-9-]{10,}|[sr]k_(?:live|test)_[A-Za-z0-9]{16,}|"
        r"AIza[0-9A-Za-z_-]{35}|npm_[A-Za-z0-9]{36,}|sk-proj-[A-Za-z0-9_-]{20,})\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{8,}\b")),
    ("bearer_token", re.compile(r"(?i)\b(?:Bearer|Token|ApiKey)\s*:?\s+(?P<v>[A-Za-z0-9._~+/=-]{8,})")),
    ("cli_credential", re.compile(r"(?i)(?:\bcurl\b[^\n]*?\s-u\s+[^\s:]+:|\b(?:mysql|mariadb)\b[^\n]*?\s-p)(?P<v>[^\s]{4,})")),
    ("basic_auth", re.compile(r"(?i)\bBasic\s+(?P<v>(?=[A-Za-z0-9+/=]*\d)[A-Za-z0-9+/]{8,}={0,2})")),
    ("kv_secret", re.compile(r"(?i)[\"']?(?:" + _STRONG_KEYS + r")\b[\"']?\s*(?:[:=]|%3[da])\s*" + _VALUE)),
    ("kv_secret", re.compile(r"(?i)[\"']?(?:" + _GENERIC_KEYS + r")\b[\"']?\s*(?:[:=]|%3[da])\s*"
                             r"""(?:"(?P<v1>(?:\\.|[^"\\]){8,})"|'(?P<v2>[^']{8,})'|["']?(?P<v3>[^\s"',;}\]]{8,}))""")),
    ("xml_secret", re.compile(r"(?i)<(?:" + _STRONG_KEYS + r")\s*>(?P<v>[^<]{4,})</")),
    ("url_credential", re.compile(r"://[^/\s:@]*:(?P<v>[^/\s@]{3,})@")),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("ssn", re.compile(r"\b\d{3}[- .]\d{2}[- .]\d{4}\b")),
    ("iban", re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,3})?\b")),
    ("card", re.compile(r"\b(?:\d[ -]?){12,18}\d\b")),
    ("phone", re.compile(r"(?<!\d)(?:\+?1[\s.-]?)?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}(?!\d)")),
    ("phone", re.compile(r"(?<!\d)\+\d{1,3}[\s.-]\d{2,4}[\s.-]\d{3,4}[\s.-]\d{4}(?!\d)")),
    ("ipv6", re.compile(r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Fa-f:])")),
    ("ipv4", re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")),
]

# Detection runs on a normalised view so zero-width characters, Cyrillic
# homoglyphs and fullwidth forms cannot smuggle a key name past the
# patterns. Every normalised char maps back to an original index, so
# spans (and hashes) always cover the original bytes.
_ZERO_WIDTH = {"\u200b", "\u200c", "\u200d", "\ufeff", "\u00ad", "\u2060"}
_CONFUSABLES = dict(zip("аеорсхуАВЕКМНОРСТХ", "aeopcxyABEKMHOPCTX"))

def _normalise(text):
    out, index = [], []
    for i, ch in enumerate(text):
        if ch in _ZERO_WIDTH:
            continue
        if "\uff01" <= ch <= "\uff5e":          # fullwidth ASCII
            ch = chr(ord(ch) - 0xFEE0)
        ch = _CONFUSABLES.get(ch, ch)
        out.append(ch); index.append(i)
    return "".join(out), index

def luhn_ok(digits):
    s, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d = d * 2 - 9 if d * 2 > 9 else d * 2
        s += d; alt = not alt
    return s % 10 == 0

def find_redactions(text):
    """Return sorted, non-overlapping (start, end, type) spans in the
    ORIGINAL text. Earlier patterns win overlaps; longer span wins ties."""
    norm, index = _normalise(text)
    cands = []
    for prio, (typ, rx) in enumerate(PATTERNS):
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
            if typ == "kv_secret" and value.lower() in ("null", "true", "false", "none",
                    "minimum", "policy", "required", "must", "reset", "expired"):
                continue
            if typ == "iban":
                compact = value.replace(" ", "")
                rearranged = compact[4:] + compact[:4]
                numeric = "".join(str(int(c, 36)) for c in rearranged)
                if not (15 <= len(compact) <= 34 and int(numeric) % 97 == 1):
                    continue
            if typ == "ipv6":
                try:
                    ipaddress.IPv6Address(value)
                except ValueError:
                    continue
            # Map back to original coordinates (span covers any
            # zero-width characters hiding inside it).
            o_start, o_end = index[start], index[end - 1] + 1
            cands.append((o_start, prio, -(o_end - o_start), o_end, typ))
    cands.sort()
    chosen, occupied_until = [], -1
    for start, prio, neglen, end, typ in cands:
        if start >= occupied_until:
            chosen.append((start, end, typ)); occupied_until = end
    return chosen

def sha(s):
    return hashlib.sha256(s.encode("utf-8", "surrogatepass")).hexdigest()

def redact(text):
    spans = find_redactions(text)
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
        out.append(text[last:start]); out.append(f"[REDACTED:{typ}#{i}]"); last = end
    out.append(text[last:])
    redacted = "".join(out)
    receipt = {"tool": "proofline", "version": 1, "count": len(entries),
               "input_sha256": sha(text), "output_sha256": sha(redacted),
               "entries": entries, "head": prev}
    return redacted, receipt

_ENTRY_KEYS = {"i", "type", "line", "col", "len", "value_sha256", "prev", "chain"}

def verify(redacted, receipt):
    """Check receipt integrity against the redacted text. Returns (ok, reason).
    Malformed receipts fail cleanly; they never raise."""
    if not isinstance(receipt, dict) or not isinstance(receipt.get("entries"), list):
        return False, "malformed receipt"
    if receipt.get("output_sha256") != sha(redacted):
        return False, "output hash mismatch: redacted text was altered"
    placeholders = set(re.findall(r"\[REDACTED:[a-z0-9_]+#\d+\]", redacted))
    prev = "0" * 64
    for i, e in enumerate(receipt["entries"]):
        if not isinstance(e, dict) or set(e) != _ENTRY_KEYS:
            return False, f"entry {i} malformed"
        if e["i"] != i or e["prev"] != prev:
            return False, f"chain broken at entry {i}"
        body = {k: e[k] for k in ("i", "type", "line", "col", "len", "value_sha256", "prev")}
        if sha(json.dumps(body, sort_keys=True)) != e["chain"]:
            return False, f"entry {i} was altered"
        if f"[REDACTED:{e['type']}#{i}]" not in placeholders:
            return False, f"placeholder for entry {i} missing from output"
        prev = e["chain"]
    if receipt.get("head") != prev or receipt.get("count") != len(receipt["entries"]):
        return False, "receipt head/count mismatch"
    return True, f"ok: {receipt['count']} redactions, chain intact"

def main(argv=None):
    p = argparse.ArgumentParser(prog="proofline", description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("redact", help="redact a log file (or stdin with -)")
    r.add_argument("input"); r.add_argument("--receipt", default="receipt.json")
    v = sub.add_parser("verify", help="verify redacted output against its receipt")
    v.add_argument("redacted"); v.add_argument("receipt")
    a = p.parse_args(argv)
    try:
        if a.cmd == "redact":
            raw = sys.stdin.buffer.read() if a.input == "-" else open(a.input, "rb").read()
            text = raw.decode("utf-8", "surrogateescape")
            redacted, receipt = redact(text)
            sys.stdout.buffer.write(redacted.encode("utf-8", "surrogateescape"))
            with open(a.receipt, "w") as f:
                json.dump(receipt, f, indent=2)
            print(f"proofline: {receipt['count']} redactions, receipt -> {a.receipt}", file=sys.stderr)
            return 0
        redacted = open(a.redacted, "rb").read().decode("utf-8", "surrogateescape")
        receipt = json.load(open(a.receipt))
    except (OSError, ValueError) as exc:
        print(f"proofline: {exc}", file=sys.stderr)
        return 1
    ok, reason = verify(redacted, receipt)
    print(reason)
    return 0 if ok else 1

if __name__ == "__main__":
    sys.exit(main())
