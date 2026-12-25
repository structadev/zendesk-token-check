import json
import os
import subprocess
import sys

import pytest

from zendesk_token_check import cli
from zendesk_token_check.lexer import C, CONF, RUBY, SHELL, strip_generic, strip_python
from zendesk_token_check.scanner import mask, scan_paths, scan_text

HERE = os.path.dirname(__file__)
HITS = os.path.join(HERE, "fixtures", "hits")
CLEAN = os.path.join(HERE, "fixtures", "clean")

# Every fake secret typed into the fixtures. None may ever reach any output.
SECRETS = [
    "Fz3kQ9xT7bLm2Wc8Rj5Hd1Vn6Yp4Sa0GeUiOqZtX",
    "6wiIBWbGkBMo1mRDMuVwkw1EPsNkeUj95PIz2akv",
    "amFuZUBleGFtcGxlLmNvbS90b2tlbjo2d2lJQldiR2tCTW8xbVJETXVWd2t3MUVQc05rZVVqOTVQSXoyYWt2",
    "9hT2kLmN4pQrS6vWxY8zAbC1dEfG3iJ5oUu7BbXx",
    "Q1w2E3r4T5y6U7i8O9p0AaSsDdFfGgHhJjKkLlZz",
    "jane.doe@example.com", "bot@example.com",
]

EXPECTED = {
    ("backup.sh", 3, "ZD101"), ("backup.sh", 4, "ZD101"), ("backup.sh", 5, "ZD102"),
    ("backup.sh", 3, "ZD501"),
    ("client.js", 5, "ZD202"), ("client.js", 9, "ZD101"),
    ("zaf_app.js", 4, "ZD101"),
    ("client.rb", 8, "ZD203"), ("client.rb", 10, "ZD101"),
    ("client.php", 5, "ZD204"),
    ("main.go", 9, "ZD205"),
    ("App.java", 6, "ZD206"),
    ("main.tf", 5, "ZD207"),
    ("webhook.json", 7, "ZD101"),
    ("tap_config.yaml", 5, "ZD302"),
    ("prod.env", 3, "ZD301"), ("prod.env", 5, "ZD302"),
    ("theme/manifest.json", 5, "ZD401"),
    ("report.ipynb", 3, "ZD101"),
    ("sync_tickets.py", 8, "ZD301"), ("sync_tickets.py", 13, "ZD101"), ("sync_tickets.py", 15, "ZD101"),
    ("sync_tickets.py", 20, "ZD201"), ("sync_tickets.py", 22, "ZD501"),
}


def test_fixture_findings_are_exactly_the_expected_ones():
    findings, files = scan_paths([HITS])
    got = {(f.file, f.line, f.rule) for f in findings}
    assert got == EXPECTED
    assert files == 15


def test_clean_fixtures_report_nothing():
    findings, _ = scan_paths([CLEAN])
    assert [(f.file, f.line, f.rule) for f in findings] == []


@pytest.mark.parametrize("fmt", ["text", "json", "markdown", "csv"])
def test_no_secret_or_email_in_any_output(fmt, capsys):
    cli.main([HITS, "--format", fmt, "--exit-zero"])
    out = capsys.readouterr().out
    for s in SECRETS:
        assert s not in out
    assert "****" in out


def test_hardcoded_secrets_are_flagged():
    findings, _ = scan_paths([HITS])
    hard = {(f.file, f.line) for f in findings if f.hardcoded_secret}
    assert hard == {("backup.sh", 4), ("backup.sh", 5), ("sync_tickets.py", 20),
                    ("prod.env", 3), ("tap_config.yaml", 5), ("webhook.json", 7)}


def test_json_report_matches_schema_shape():
    findings, files = scan_paths([HITS])
    rep = cli.build_report(findings, files)
    schema = json.load(open(os.path.join(HERE, "..", "schemas", "output.schema.json")))
    assert set(rep) == set(schema["required"])
    item = schema["properties"]["findings"]["items"]
    for f in rep["findings"]:
        assert set(f) == set(item["required"])
        assert f["confidence"] in ("high", "medium", "low")
    assert rep["summary"]["total"] == len(EXPECTED)
    json.dumps(rep)


def test_exit_codes(tmp_path, capsys):
    assert cli.main([HITS]) == 1
    assert cli.main([HITS, "--exit-zero"]) == 0
    assert cli.main([CLEAN]) == 0
    assert cli.main([str(tmp_path / "missing")]) == 2
    # low-confidence findings alone do not fail the run
    p = tmp_path / "zendesk.env"
    p.write_text("ZENDESK_TOKEN=abc\n")
    assert cli.main([str(p)]) == 0
    capsys.readouterr()


def test_filters(capsys):
    cli.main([HITS, "--format", "json", "--min-confidence", "high", "--skip-rule", "ZD101", "--exit-zero"])
    rep = json.loads(capsys.readouterr().out)
    assert rep["findings"] and all(f["confidence"] == "high" and f["rule"] != "ZD101" for f in rep["findings"])


def test_module_entry_point_runs():
    env = dict(os.environ, PYTHONPATH=os.path.join(HERE, "..", "src"))
    r = subprocess.run([sys.executable, "-m", "zendesk_token_check", CLEAN], capture_output=True, text=True, env=env)
    assert r.returncode == 0 and "0 findings" in r.stdout


def test_inline_ignore():
    code = 'import requests\nu = "https://a.zendesk.com"\nauth = (email + "/token", t)  # zendesk-token-check: ignore\n'
    assert scan_text(code, "x.py") == []
    assert len(scan_text(code.replace("  # zendesk-token-check: ignore", ""), "x.py")) == 1


@pytest.mark.parametrize("code,path,rule", [
    ('curl -u "${EMAIL}/token:${TOKEN}" https://x.zendesk.com/api/v2/users.json\n', "a.sh", "ZD101"),
    ('creds = base64.b64encode(("%s/token:%s" % (email, tok)).encode())  # zendesk\n', "a.py", "ZD101"),
    ('$auth = base64_encode($email . "/token:" . $token); // zendesk\n', "a.php", "ZD101"),
    ('req.SetBasicAuth(email+"/token", apiToken) // zendesk\n', "a.go", "ZD101"),
    ('const auth = { username: `${email}/token`, password: tok }; // zendesk\n', "a.ts", "ZD101"),
    ('ZENDESK_USER=ops@example.com/token\nHOST=x.zendesk.com\n', ".env", "ZD101"),
    ('var c = new RestClient("https://x.zendesk.com") { Authenticator = new HttpBasicAuthenticator(user + "/token", tok) };\n',
     "a.cs", "ZD101"),
    ('from zenpy import Zenpy\ncreds = {"email": e, "token": t, "subdomain": s}\nz = Zenpy(**creds)\n', "a.py", "ZD201"),
    ('import { createClient } from "node-zendesk";\nconst c = createClient({ username, token, subdomain });\n', "a.ts", "ZD202"),
    ('zendeskApiToken: abc\n', "values.yaml", "ZD301"),
    ('const t = process.env.ZD_API_TOKEN;\n', "a.js", "ZD301"),
    ('resource "x" "y" {\n  zendesk_api_token = var.t\n}\n', "a.tf", "ZD301"),
])
def test_more_true_positives(code, path, rule):
    assert rule in {f.rule for f in scan_text(code, path)}


@pytest.mark.parametrize("code,path", [
    ('url = f"{zendesk_base_url}/token"\n', "a.py"),
    ('fetch(`${ZENDESK_HOST}/oauth/token`)\n', "a.js"),
    ('r = requests.post("https://x.zendesk.com/oauth/tokens", data=d)\n', "a.py"),
    ('from zenpy import Zenpy\nz = Zenpy(subdomain=s, oauth_token=t)\nwebhook = {"token": "abc"}\n', "a.py"),
    ('import {createClient} from "node-zendesk";\ncreateClient({ token: t, oauth: true, subdomain });\n', "a.ts"),
    ('ZENDESK_OAUTH_ACCESS_TOKEN=abc\nZENDESK_WEBHOOK_SIGNING_SECRET=x\nZENDESK_CHAT_TOKEN=y\n', ".env"),
    ('openapi: 3.0.0\ninfo:\n  description: curl -u {email}/token:{api_token} https://x.zendesk.com\n', "spec.yaml"),
    ('// zendesk\n/* auth: email + "/token" */\nconst x = 1;\n', "a.js"),
    ('x = 1\n"""\nzendesk: requests.get(u, auth=(e + "/token", t))\n"""\n', "a.py"),
    ('email/token:abc123 written in a text file about zendesk\n', "notes.txt"),
    ('const r = "/api/v2/incremental/tickets";\n', "no_context.js"),
])
def test_true_negatives(code, path):
    assert scan_text(code, path) == []


@pytest.mark.parametrize("code", [
    'const u = `${userServiceUrl}/token`; // zendesk\n',
    'const u = accountsBase + "/token"; // zendesk\n',
    'const u = userApi + "/token";\n',
    'url = f"{login_host}/token"  # zendesk\n',
    'url = "%s/token" % admin_endpoint  # zendesk\n',
    'const u = `${config.accountServiceBaseUrl}/token:refresh`; // zendesk\n',
    'const u = isUser ? "/token" : "/other"; // zendesk\n',
])
def test_oauth_urls_with_user_like_names_are_not_reported(code):
    assert scan_text(code, "a.py" if code.startswith("url") else "a.js") == []


def test_email_like_names_still_reported():
    for code in ('a = `${userEmail}/token`; // zendesk\n', 'a = agentLogin + "/token"; // zendesk\n',
                 'a = `${cfg.user}/token:${t}`; // zendesk\n'):
        assert [f.rule for f in scan_text(code, "a.js")] == ["ZD101"]


def test_tuple_literal_token_is_flagged_as_written_in_file():
    code = 'import requests  # zendesk\nauth = ("ops@example.com/token", "Fz3kQ9xT7bLm2Wc8Rj5Hd1Vn6Yp4Sa0GeUiOqZtX")\n'
    (f,) = scan_text(code, "a.py")
    assert f.hardcoded_secret and "Fz3kQ9" not in f.snippet


def test_sunshine_keys_are_out_of_scope():
    assert scan_text("sunshine:\n  zendesk_api_key: abc\n", "c.yaml") == []
    assert scan_text("ZENDESK_SUNSHINE_API_KEY=abc\n", ".env") == []
    assert [f.rule for f in scan_text("support:\n  zendesk_api_key: abc\n", "c.yaml")] == ["ZD301"]


def test_mask():
    assert mask("curl -u a.b@c.com/token:abcDEF123456 x") == "curl -u a***@c.com/token:**** x"
    assert mask('curl -u "$E/token:$T"') == 'curl -u "$E/token:$T"'
    assert "Q1w2E3r4T5y6U7i8O9p0AaSsDdFfGgHhJjKkLlZz" not in mask("X=Q1w2E3r4T5y6U7i8O9p0AaSsDdFfGgHhJjKkLlZz")
    assert mask("token = os.environ['ZENDESK_API_TOKEN_FOR_PRODUCTION']") == "token = os.environ['ZENDESK_API_TOKEN_FOR_PRODUCTION']"


def test_lexers_keep_line_count_and_strings():
    for fam, src in [(RUBY, 'a = "#{e}/token" # c\n=begin\nx\n=end\nb'), (SHELL, "a 'x # y' # c\n# d\n"),
                     (CONF, "k: don't # c\nu: http://a/b\n"), (C, 'a(`${e}/token`); // c\n/* x\ny */ b("//k")')]:
        out = strip_generic(src, fam)
        assert out.count("\n") == src.count("\n") and len(out) == len(src)
    assert '"#{e}/token"' in strip_generic('a = "#{e}/token" # c', RUBY)
    assert "# y" in strip_generic("a 'x # y' # c", SHELL) and " c" not in strip_generic("a 'x # y' # c", SHELL)
    py = strip_python('"""doc"""\nx = "a#b"  # c\ndef f():\n    "doc"\n    return 1\n')
    assert "doc" not in py and '"a#b"' in py and "# c" not in py
    # broken Python still gets comments removed
    assert "secret" not in strip_python("def f(:\n  x = 1 # secret\n")


def test_csv_has_one_row_per_finding_with_replacement(capsys):
    import csv, io
    cli.main([HITS, "--format", "csv", "--exit-zero"])
    rows = list(csv.DictReader(io.StringIO(capsys.readouterr().out)))
    assert len(rows) == len(EXPECTED)
    assert all(r["file"] and r["line"].isdigit() and r["replacement"] and r["stops_on"] for r in rows)
