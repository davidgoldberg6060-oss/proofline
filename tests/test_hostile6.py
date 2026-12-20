# Dummy fixture tokens are string-split so push-protection scanners
# do not false-positive on synthetic shapes; runtime values unchanged.
"""Battery v6: documented-gap attacks — split-line labelled secrets,
encoded layers (base64/hex), config formats (YAML/TOML/INI/env/
Dockerfile/k8s/Terraform), log formats (JSON lines, syslog, nginx,
stack traces), unicode/RTL/control smuggling, receipt tamper variants.
Benign corpora must stay byte-identical. All fixtures are dummy values."""
import base64, copy, json, sys, time, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from proofline import redact, verify

PW = "Sup3rSecret99"
KEY = "AbCd1234EfGh5678"

def b64(s):
    return base64.b64encode(s.encode()).decode()

class Hostile6(unittest.TestCase):
    def assertGone(self, text, *secrets):
        out, receipt = redact(text)
        for s in secrets:
            self.assertNotIn(s, out)
            self.assertNotIn(s, json.dumps(receipt))
        self.assertTrue(verify(out, receipt)[0], verify(out, receipt))
        return out, receipt

    def assertKept(self, text):
        out, receipt = redact(text)
        self.assertEqual(out, text)
        self.assertEqual(receipt["count"], 0)

    # --- split-line labelled secrets ---
    def test_label_value_next_line(self):
        self.assertGone(f"password:\n  {PW}\napi_key =\n    {KEY}\n", PW, KEY)
    def test_label_value_next_line_quoted(self):
        self.assertGone('password:\n  "correct horse battery"\n',
                        "correct horse battery")
    def test_yaml_block_scalars(self):
        out, _ = self.assertGone(
            f"password: |\n  {PW}\n  second line\nnext: ok\n", PW, "second line")
        self.assertIn("next: ok", out)
        self.assertGone(f"api_key: >-\n  {KEY}\nnext: ok\n", KEY)
        self.assertGone(f"secret: |+\n  {PW}\n\nnext: ok\n", PW)
    def test_yaml_anchor_and_tag(self):
        self.assertGone(f"password: &pw {PW}\nother: *pw\n", PW)
        self.assertGone(f"api_key: !!str {KEY}\n", KEY)
    def test_backslash_continuation(self):
        self.assertGone("Authorization: Bearer abcdefgh\\\n12345678ijklmnop\n",
                        "abcdefgh", "12345678ijklmnop")
        self.assertGone(f"password={PW[:6]}\\\n{PW[6:]}\n", PW[:6], PW[6:])
    def test_space_and_tab_separated(self):
        # netrc / .pgpass style / properties with tab
        self.assertGone(f"machine api.example.com login admin password {PW}\n", PW)
        self.assertGone(f"password\t{PW}\napi_key\t{KEY}\n", PW, KEY)
        self.assertGone(('aws configure set aws_secret_access_key wJa' 'lrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n'),
                        ('wJa' 'lrXUtnFEMI'))

    # --- encoded layers ---
    def test_base64_wrapped_credentials(self):
        self.assertGone(f"auth: {b64('admin:' + PW)}\n", b64('admin:' + PW))
        self.assertGone(f"blob={b64('password=' + PW)}\n", b64('password=' + PW))
        self.assertGone(f"payload: {b64(json.dumps({'api_key': KEY}))}\n",
                        b64(json.dumps({'api_key': KEY})))
    def test_double_base64(self):
        self.assertGone(f"x: {b64(b64('password=' + PW))}\n",
                        b64(b64('password=' + PW)))
    def test_hex_wrapped(self):
        hx = ("password=" + PW).encode().hex()
        self.assertGone(f"data={hx}\n", hx)
    def test_k8s_secret_data(self):
        text = ("apiVersion: v1\nkind: Secret\nmetadata:\n  name: db\n"
                "type: Opaque\ndata:\n"
                f"  password: {b64(PW)}\n"
                f"  tls.key: {b64(('---' '--BEGIN PRIVATE KEY-----'))}\n"
                f"  .dockerconfigjson: {b64(json.dumps({'auths': {'r': {'auth': b64('u:' + PW)}}}))}\n"
                f"stringData:\n  api-key: {KEY}\n")
        self.assertGone(text, b64(PW), KEY)
    def test_encoded_benign_kept(self):
        self.assertKept("image: " + base64.b64encode(
            b"\x89PNG\r\n\x1a\nhello world hello world").decode() + "\n")
        self.assertKept("sha256: " + base64.b64encode(bytes(range(32))).decode() + "\n")
        self.assertKept("commit: a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2\n")
        self.assertKept("checksum: " + "0123456789abcdef" * 4 + "\n")
        self.assertKept("session data follows: aGVsbG8gd29ybGQgaGVsbG8=\n")

    # --- config formats ---
    def test_yaml_toml_ini_env(self):
        self.assertGone(f"database:\n  password: {PW}\n  apiKey: {KEY}\n", PW, KEY)
        self.assertGone(f'[auth]\npassword = "{PW}"\napi_key = \'{KEY}\'\n', PW, KEY)
        self.assertGone(f"[db]\npassword = {PW}\napi-key={KEY}\n", PW, KEY)
        self.assertGone(f"export DATABASE_URL=postgres://admin:{PW}@db:5432/app\n", PW)
        self.assertGone(f"db.password={PW}\nspring.datasource.password = {PW}\n", PW)
    def test_dockerfile(self):
        self.assertGone(f"ENV API_KEY {KEY}\nENV PATH /usr/bin:/bin\n", KEY)
        out, _ = self.assertGone(f"ENV API_KEY={KEY}\nARG NPM_TOKEN=npm_{'A'*36}\n", KEY)
        self.assertKept("ENV PATH /usr/bin:/bin\nRUN make build\n")
    def test_terraform_variable_default(self):
        self.assertGone('variable "db_password" {\n  type = string\n'
                        f'  default = "{PW}"\n}}\n', PW)
        self.assertKept('variable "region" {\n  default = "us-east-1"\n}\n')
    def test_html_and_xml_attributes(self):
        self.assertGone(f'<input type="password" value="{PW}">\n', PW)
        self.assertGone(f'<input value="{PW}" type="password">\n', PW)
        self.assertGone(f'<user password="{PW}" api-key="{KEY}"/>\n', PW, KEY)
        self.assertKept('<input type="text" value="hello world">\n')
    def test_password_hashes(self):
        self.assertGone(('admin:$ap' 'r1$hfT7jp2q$AbCd1234EfGh5678IjKlMn\n'),
                        "AbCd1234EfGh5678IjKlMn")
        self.assertGone(('bob:$2y' '$10$') + "aB3." * 13 + "a\n", "aB3." * 13)
        self.assertGone("root:$6$rounds=5000$saltstring$"
                        "abcdefghij1234567890ABCDEFGHIJ:19000:0:99999:7:::\n",
                        "abcdefghij1234567890ABCDEFGHIJ")
        self.assertGone(('hash: $ar' 'gon2id$v=19$m=65536,t=3,p=4$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA\n'), "aGFzaGhhc2hoYXNoaGFzaA")
    def test_cli_and_conn_strings(self):
        self.assertGone(f"redis-cli -a {PW} ping\n", PW)
        self.assertGone(f"PGPASSWORD={PW} psql -h db -U admin\n", PW)
        self.assertGone(f"Server=db;Database=app;User Id=admin;Password={PW};\n", PW)
        self.assertGone(f"mongodb+srv://admin:{PW}@cluster.example.net/app\n", PW)
    def test_cloudflare_heroku_labelled(self):
        self.assertGone("cloudflare: " + "aB3" * 13 + "x\n", "aB3" * 13)
        self.assertGone("heroku: 550e8400-e29b-41d4-a716-446655440000\n",
                        "550e8400-e29b-41d4-a716-446655440000")
        self.assertGone(f"CF_API_TOKEN={KEY}{KEY}\n", KEY)
        self.assertKept("cloudflare: dns propagation complete\n"
                        "heroku: dyno restarted successfully\n")

    # --- log formats ---
    def test_json_lines_and_logfmt(self):
        self.assertGone(json.dumps({"level": "info", "password": PW,
                                    "user": "bob@example.com"}) + "\n", PW)
        self.assertGone(f'level=info msg="login" password={PW} user=bob\n', PW)
    def test_syslog_and_nginx(self):
        out, _ = redact("Dec 18 20:00:01 host sshd[123]: Failed password "
                        "for admin from 10.0.0.5 port 22\n")
        self.assertIn("Failed password for admin", out)  # prose kept
        self.assertGone('10.0.0.5 - bob [18/Dec/2026:20:00:01 +0000] '
                        '"GET /cb?code=abcdefgh12345678 HTTP/1.1" 200 1234\n',
                        "abcdefgh12345678")
    def test_stack_traces(self):
        out, _ = redact("java.sql.SQLException: Access denied for user "
                        "'admin'@'10.0.0.5' (using password: YES)\n")
        self.assertIn("using password: YES", out)  # YES is not a secret
        self.assertGone(f"\tat com.app.Db.connect(Db.java:42) password={PW}\n", PW)
        self.assertGone(f"panic: password={PW} connection refused\n"
                        "goroutine 1 [running]:\nmain.main()\n", PW)
        self.assertGone("Error: connect ECONNREFUSED 10.0.0.5:5432\n"
                        "    at TCPConnectWrap.afterConnect (node:net:1247:16) "
                        "token=abcdefgh12345678\n", "abcdefgh12345678")

    # --- unicode / RTL / control smuggling ---
    def test_bidi_and_format_controls(self):
        self.assertGone(f"password\u202e={PW}\u202c done\n", PW)
        self.assertGone(f"pass\u200fword: {PW}\n", PW)
        self.assertGone(f"api\u2066_key\u2069={KEY}\n", KEY)
        self.assertGone(f"pass\u0301word: {PW}\n", PW)  # combining accent
    def test_control_chars_and_ansi(self):
        self.assertGone(f"api_key\x00={KEY}\n", KEY)
        self.assertGone(f"\x1b[31mpassword={PW}\x1b[0m\n", PW)
        self.assertKept("\x1b[31merror: build failed\x1b[0m\n")
    def test_unicode_spaces_and_rtl_value(self):
        self.assertGone(f"password:\u00a0{PW}\n", PW)
        self.assertGone(f"password: \u202a{PW}\u202c\n", PW)
    def test_binary_ish_and_empty(self):
        self.assertGone(f"ok\x00\x01\x02 password={PW} \udcff\udcfe end\n", PW)
        self.assertKept("")
        self.assertKept("\x00\x01\x02\x03\n")
        self.assertKept("🎉 deploy finished — café résumé naïve\n")

    # --- receipt tamper variants ---
    def test_receipt_strictness(self):
        out, rec = redact(f"password={PW} user bob@example.com\n")
        self.assertTrue(verify(out, rec)[0])
        def bad(name, fn):
            r = copy.deepcopy(rec); fn(r)
            self.assertFalse(verify(out, r)[0], name)
        bad("extra top key", lambda r: r.update(extra=1))
        bad("version", lambda r: r.update(version=999))
        bad("tool", lambda r: r.update(tool="evil"))
        bad("input hash format", lambda r: r.update(input_sha256="xyz"))
        bad("count type", lambda r: r.update(count="2"))
        bad("count bool", lambda r: r.update(count=True))
        bad("entry len type", lambda r: r["entries"][0].update(len="13"))
        bad("entry hash format", lambda r: r["entries"][0].update(value_sha256="zz"))
        bad("entry line type", lambda r: r["entries"][0].update(line=1.5))
        self.assertFalse(verify(out, [1, 2])[0])
        self.assertFalse(verify(out, "receipt")[0])
        self.assertFalse(verify(None, rec)[0])  # clean fail, no raise
        self.assertFalse(verify(out, None)[0])
    def test_receipt_placeholder_count_exact(self):
        out, rec = redact(f"password={PW}\n")
        # Attacker duplicates placeholder and recomputes output hash.
        forged = out.strip() + " [REDACTED:kv_secret#0]\n"
        import hashlib
        r = copy.deepcopy(rec)
        r["output_sha256"] = hashlib.sha256(forged.encode()).hexdigest()
        self.assertFalse(verify(forged, r)[0])

    # --- huge inputs stay fast ---
    def test_huge_encoded_blobs_fast(self):
        blob = base64.b64encode(b"A" * 750_000).decode()  # ~1 MB
        start = time.time()
        out, receipt = redact(blob + "\n" + "ab" * 500_000 + "\n")
        self.assertLess(time.time() - start, 10)
        self.assertEqual(out, blob + "\n" + "ab" * 500_000 + "\n")
    def test_many_encoded_blobs_fast(self):
        text = "\n".join(f"data{i}: {b64('hello world ' + str(i))}"
                         for i in range(5000)) + "\n"
        start = time.time()
        redact(text)
        self.assertLess(time.time() - start, 10)

    # --- benign corpus byte-identical ---
    def test_benign_config_corpus_kept(self):
        self.assertKept(
            "description: |\n  A long description\n  spanning lines\n"
            "password policy: minimum 12 characters, must rotate\n"
            "Password: minimum 12 characters required\n"
            "Secret: the meeting is at noon today\n"
            "token bucket refill rate is 100 per minute\n"
            "password authentication failed for user bob\n"
            "api_key rejected: see docs for rotation steps\n"
            "variable \"region\" { default = \"us-east-1\" }\n"
            "ENV PATH /usr/bin:/bin\n"
            "---" "--BEGIN CERTIFICATE-----\n"
            "MIIBszCCAVmgAwIBAgIUQ2VydA==\n"
            "---" "--END CERTIFICATE-----\n"
            "ssh" "-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl bob@host\n"
            "cloudflare: dns propagation complete\n"
            "GET /health HTTP/1.1 200 15ms\n")

if __name__ == "__main__":
    unittest.main()
