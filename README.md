# zendesk-token-check: find Zendesk API-token authentication before 2027-04-30

A script that runs once a month still holds a Zendesk API token, and nobody will notice until its
next run fails. On **April 30, 2027** Zendesk permanently deactivates every remaining API token, with
no extension ([Zendesk announcement](https://support.zendesk.com/hc/en-us/articles/10851263566234),
[OAuth migration guide](https://developer.zendesk.com/documentation/authentication/oauth-migration/)).
Anything that still sends `email/token:api_token` gets `401` from that day.

`zendesk-token-check` reads a codebase and lists every place that still uses an API token, per file
and line, with the OAuth replacement for that exact library. Built for helpdesk consultants, agencies
and in-house teams: the Markdown or CSV report can be handed to a client or a ticket as is. It works
offline: it never calls Zendesk, sends nothing anywhere, and never prints a token value (values and
email addresses are masked).

```bash
pip install zendesk-token-check
zendesk-token-check path/to/repo
zendesk-token-check path/to/repo --format markdown -o zendesk-token-report.md   # client-ready report
zendesk-token-check path/to/repo --format csv -o zendesk-token-report.csv       # one row per finding
```

```
zendesk-token-check 0.1.0: Zendesk API tokens stop working on 2027-04-30 (126 days left).
Scanned 15 files, 24 findings.

ZD101  Basic auth with '<email>/token' (API token)  [stops 2027-04-30]
  high   backup.sh:4  !! token value is written in the file: revoke it
         curl -u j***@example.com/token:**** https://acme.zendesk.com/api/v2/users.json
  high   sync_tickets.py:13
         auth=(EMAIL + "/token", API_TOKEN),
  Fix:  Create an OAuth client in Admin Center, get an access token from POST /oauth/tokens ...

ZD201  zenpy client created with token=  [stops 2027-04-30]
  high   sync_tickets.py:20  !! token value is written in the file: revoke it
         token="****",
  Fix:  Use Zenpy(subdomain=..., oauth_token=access_token). ...
```

## Why a code scanner

Zendesk's own usage report covers only the **previous 7 days** of API-token requests. A job that runs
monthly, a disaster-recovery script, or a branch that is not deployed never shows up there. Reading
the code finds them.

## What it finds

| Rule | Finds | Stops |
|---|---|---|
| ZD101 | Basic auth built as `<email>/token:<token>` or a `<email>/token` user name: curl `-u`, `requests` auth tuples, f-strings, template literals, ZAF `{{setting.token}}`, webhook `basic_auth` | 2027-04-30 |
| ZD102 | A ready-made `Authorization: Basic ...` header whose decoded value contains `/token:` | 2027-04-30 |
| ZD201 | [zenpy](https://github.com/facetoe/zenpy): `Zenpy(token=...)` or a credentials dict with `token` | 2027-04-30 |
| ZD202 | [node-zendesk](https://github.com/blakmatrix/node-zendesk): `createClient({ username, token })` without `oauth: true` | 2027-04-30 |
| ZD203 | Ruby [zendesk_api](https://github.com/zendesk/zendesk_api_client_rb): `config.token =` | 2027-04-30 |
| ZD204 | [zendesk_api_client_php](https://github.com/zendesk/zendesk_api_client_php): `setAuth('basic', ...)` | 2027-04-30 |
| ZD205 | [go-zendesk](https://github.com/nukosuke/go-zendesk): `NewAPITokenCredential` | 2027-04-30 |
| ZD206 | [zendesk-java-client](https://github.com/cloudbees-oss/zendesk-java-client): `.setToken(...)` | 2027-04-30 |
| ZD207 | Terraform `provider "zendesk"` with `token =` | 2027-04-30 |
| ZD301 | Settings and variables named like `ZENDESK_API_TOKEN`, `zendesk_api_token`, `zendeskApiToken`, `ZD_API_KEY` | 2027-04-30 |
| ZD302 | Unclear names in a Zendesk context (`ZENDESK_TOKEN`, `api_token:` under `zendesk:`), to review | 2027-04-30 |
| ZD401 | Help Center theme `manifest.json` with `api_version` 1 to 3 (import blocked 2027-03-01, removed 2027-08-03) | 2027-08-03 |
| ZD501 | Incremental API endpoints, which Zendesk closes to **third-party** apps (rollout ends 2027-01-19). Internal integrations are not affected, so this is always `low` | 2027-01-19 |

Files read: Python, JavaScript/TypeScript, Ruby, PHP, Go, Java, Kotlin, C#, Rust, shell, Dockerfile,
Makefile, YAML, TOML, INI, `.env*`, JSON, Terraform, HTML/Handlebars and Jupyter notebooks (code cells).

**Not reported:** anything in comments, Python docstrings, Markdown or text files, notebook Markdown
cells and OpenAPI description files. OAuth usage (`oauth_token=`, `oauth: true`, `Bearer`) is left alone.

Confidence: `high` is a known API-token pattern, `medium` is a setting that names an API token,
`low` needs a human look. The exit code is `1` when there is at least one `high` or `medium` finding.

## Options

```
zendesk-token-check [paths ...]            scan files or folders (default: .)
  --format text|json|markdown|csv          report format (JSON schema: schemas/output.schema.json)
  --min-confidence high|medium|low         hide weaker findings
  --skip-rule ZD501                        leave a rule out (repeatable)
  -o FILE                                  write the report to a file
  --exit-zero                              always exit 0 (report only)
  --list-rules                             show the rules
```

Add `zendesk-token-check: ignore` in a comment on a line to silence it.

In CI:

```yaml
- run: pip install zendesk-token-check && zendesk-token-check . --min-confidence medium
```

## The replacement

Create an OAuth client in Admin Center (**Apps and integrations > APIs > OAuth clients**, type
*Confidential*), then exchange the client id and secret for an access token:

```python
import requests

def zendesk_access_token(subdomain, client_id, client_secret, scope="read write"):
    r = requests.post(
        f"https://{subdomain}.zendesk.com/oauth/tokens",
        data={"grant_type": "client_credentials", "client_id": client_id,
              "client_secret": client_secret, "scope": scope},
        timeout=30,
    )
    r.raise_for_status()
    return r.json()["access_token"]   # expires in 30 minutes by default; request a new one after that
```

| Before | After |
|---|---|
| `curl -u "$EMAIL/token:$TOKEN" ...` | `curl -H "Authorization: Bearer $ACCESS_TOKEN" ...` |
| `requests.get(url, auth=(email + "/token", token))` | `requests.get(url, headers={"Authorization": f"Bearer {access_token}"})` |
| `Zenpy(subdomain=s, email=e, token=t)` | `Zenpy(subdomain=s, oauth_token=access_token)` |
| `createClient({ username, token, subdomain })` | `createClient({ token: accessToken, oauth: true, subdomain })` |
| `config.username = ...; config.token = ...` (Ruby) | `config.access_token = access_token` |
| `setAuth('basic', ['username' => $u, 'token' => $t])` | `setAuth('oauth', ['token' => $accessToken])` |
| `zendesk.NewAPITokenCredential(email, token)` | `zendesk.NewBearerTokenCredential(accessToken)` |
| `.setUsername(u).setToken(t)` (Java) | `.setOauthToken(accessToken)` or `.setOauthTokenProvider(...)` |

Things to know (from Zendesk's guide): with `client_credentials` the requests run as the user who
created the OAuth client; there is no refresh token in that flow; a missing scope returns `403`.
Webhooks that call back into your own Zendesk with an API token also stop; Zendesk says native OAuth
for webhooks arrives before April 2027.

## Limits

- It reads files; it cannot see tokens used by SaaS tools, no-code automations or anything not in the
  scanned folder. Also check **Admin Center > Apps and integrations > APIs > API tokens**.
- A generic call such as `auth=(user, secret)` with no `/token` and no Zendesk-named setting cannot be
  recognised.
- C# `ZendeskApi_v2` and other clients not listed above are covered only through ZD101 and ZD301.
- Dates and scope were checked against Zendesk's pages on 2026-12-25.

## FAQ

**Does it send my code or tokens anywhere?** No. There is no network code in the package.

**It flagged test files.** Tests that build API-token headers will fail or mislead after the change, so
they are listed. Use `--skip-rule` or the ignore comment if you do not want them.

**It says a token value is written in the file.** A literal value was found next to the pattern. The
report masks it, but it is in your repository history: revoke that token in Admin Center.

Not affiliated with Zendesk. Questions and bugs: [open an issue](https://github.com/structadev/zendesk-token-check/issues). MIT license.
