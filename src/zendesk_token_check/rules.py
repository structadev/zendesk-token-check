"""Detection rules. Every rule runs on comment-free text (see lexer.py)."""

from __future__ import annotations

import base64
import binascii
import json
import re
from dataclasses import dataclass
from typing import Iterator, Optional

TOKEN_DOC = "https://support.zendesk.com/hc/en-us/articles/10851263566234"
OAUTH_DOC = "https://developer.zendesk.com/documentation/authentication/oauth-migration/"
THEME_DOC = "https://developer.zendesk.com/api-reference/help_center/help-center-templates/introduction/"
INCR_DOC = "https://support.zendesk.com/hc/en-us/articles/11275429993498"

BEARER = ("Create an OAuth client in Admin Center, get an access token from POST /oauth/tokens "
          "(grant_type=client_credentials for server jobs), and send 'Authorization: Bearer <access_token>' "
          "instead of basic auth. Access tokens expire (30 minutes by default), so request a new one when needed.")


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    deadline: str
    fix: str
    docs: str


RULES = {r.id: r for r in [
    Rule("ZD101", "Basic auth with '<email>/token' (API token)", "2027-04-30", BEARER, OAUTH_DOC),
    Rule("ZD102", "Precomputed 'Authorization: Basic' header that contains an API token", "2027-04-30",
         BEARER + " The encoded header contains the token itself: revoke it after migrating.", OAUTH_DOC),
    Rule("ZD201", "zenpy client created with token=", "2027-04-30",
         "Use Zenpy(subdomain=..., oauth_token=access_token). zenpy does not refresh tokens: "
         "get a new access token and rebuild the client when it expires.", OAUTH_DOC),
    Rule("ZD202", "node-zendesk client created with an API token", "2027-04-30",
         "Use createClient({ token: accessToken, oauth: true, subdomain }) and drop username. "
         "Request a new access token when it expires.", OAUTH_DOC),
    Rule("ZD203", "zendesk_api (Ruby) client configured with config.token", "2027-04-30",
         "Replace config.username/config.token with config.access_token = <OAuth access token>.", OAUTH_DOC),
    Rule("ZD204", "zendesk_api_client_php using setAuth('basic', ...)", "2027-04-30",
         "Use $client->setAuth('oauth', ['token' => $accessToken]).", OAUTH_DOC),
    Rule("ZD205", "go-zendesk APITokenCredential", "2027-04-30",
         "Use client.SetCredential(zendesk.NewBearerTokenCredential(accessToken)).", OAUTH_DOC),
    Rule("ZD206", "zendesk-java-client built with setToken()", "2027-04-30",
         "Use .setOauthToken(accessToken) (or .setOauthTokenProvider(...) for automatic renewal) "
         "and drop setUsername/setToken.", OAUTH_DOC),
    Rule("ZD207", "Terraform provider \"zendesk\" configured with an API token", "2027-04-30",
         "The provider checked on 2026-12-25 (nukosuke/zendesk) accepts only email + API token. "
         "Plan for a provider release with OAuth support, or another way to apply this config, before the deadline.",
         TOKEN_DOC),
    Rule("ZD301", "Setting or variable that holds a Zendesk API token", "2027-04-30",
         "This value stops working. Replace it with OAuth client credentials "
         "(client id + secret) and exchange them for an access token at POST /oauth/tokens.", OAUTH_DOC),
    Rule("ZD302", "Token setting with an unclear name in a Zendesk context", "2027-04-30",
         "Check what this value holds. If it is an Admin Center API token, it stops working: "
         "move to an OAuth access token.", OAUTH_DOC),
    Rule("ZD401", "Help Center theme on Templating API v1-v3", "2027-08-03",
         "Upgrade the theme to Templating API v4 (for example with 'zcli themes:migrate <theme dir>'). "
         "Importing v1-v3 themes is blocked for all accounts from 2027-03-01; remaining themes are "
         "auto-upgraded and v1-v3 removed on 2027-08-03.", THEME_DOC),
    Rule("ZD501", "Incremental API endpoint (closed to third-party apps)", "2027-01-19",
         "Only matters if this code is a third-party app or integration that runs against other "
         "companies' Zendesk accounts: use the listed replacement endpoint (for example /api/v2/tickets, "
         "/api/v2/users, /api/v2/ticket_audits). Internal integrations on your own account are not affected.",
         INCR_DOC),
]}


@dataclass
class Hit:
    rule: str
    offset: int            # character offset in the text
    confidence: str        # high | medium | low
    note: str = ""
    hardcoded: bool = False


OPENAPI_RE = re.compile(r"""(?m)^\s*["']?(?:openapi|swagger)["']?\s*:\s*["']?\d""")
CTX_RE = re.compile(r"zendesk|zdassets|zopim", re.I)

PLACEHOLDER_RE = re.compile(
    r"^(?:[\$\{\}<>%#]|.*(?:your|example|xxxx|changeme|replace|redacted|dummy|placeholder|token_here|api_token)\b)",
    re.I)


def _is_literal_secret(value: str) -> bool:
    """True when value looks like a real secret typed into the file, not a variable."""
    v = value.strip().strip("\"'`")
    if len(v) < 16 or not re.fullmatch(r"[A-Za-z0-9_\-+/=]+", v):
        return False
    if PLACEHOLDER_RE.match(v):
        return False
    return bool(re.search(r"\d", v)) and bool(re.search(r"[A-Za-z]", v)) and not v.isupper()


def _line_bounds(text: str, pos: int) -> tuple:
    a = text.rfind("\n", 0, pos) + 1
    b = text.find("\n", pos)
    return a, (len(text) if b < 0 else b)


def _balanced(text: str, open_pos: int, limit: int = 4000) -> str:
    """Return the text inside the bracket that opens at open_pos (best effort)."""
    pairs = {"(": ")", "{": "}", "[": "]"}
    close = pairs[text[open_pos]]
    depth, i, end = 0, open_pos, min(len(text), open_pos + limit)
    while i < end:
        c = text[i]
        if c in "\"'`":
            j = i + 1
            while j < end and text[j] != c:
                j += 2 if text[j] == "\\" else 1
            i = j
        elif c == text[open_pos]:
            depth += 1
        elif c == close:
            depth -= 1
            if depth == 0:
                return text[open_pos + 1:i]
        i += 1
    return text[open_pos + 1:end]


# ---- ZD101: "<email>/token:<api token>" and "<email>/token" user names -----------------

URL_END = re.compile(r"(?:url|uri|host|hostname|base|domain|endpoint|server|service|svc|path|issuer|authority|"
                     r"tenant|route|prefix|origin|root|api|gateway|proxy|site|link|href)s?$", re.I)
EMAILISH = r"e?mail|user|login|agent|admin|account"


def _kind(expr: str) -> str:
    """Classify what stands before '/token': 'email', 'url' or ''.

    The last identifier decides. A name that ends in a URL word (userServiceUrl,
    accountsBase, loginHost) is an address, whatever else the name contains.
    """
    if re.search(r"[\w.+\-]@[\w\-]+\.[A-Za-z]", expr):
        return "email"
    names = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", expr)
    if not names:
        return ""
    last = names[-1]
    if URL_END.search(last):
        return "url"
    return "email" if re.search(EMAILISH, last, re.I) else ""

# user part directly followed by /token: (curl -u, f-strings, template literals, ZAF settings)
COLON_RE = re.compile(r"(?<![\w/.\-])(?P<user>[^\s\"'`:/,;(=\\]{1,80})/token:(?P<secret>[^\s\"'`)\\,;]*)")
# a string that starts with /token: (email + "/token:" + token)
COLON_LEAD_RE = re.compile(r"(?P<q>[\"'`])/token:(?P<secret>[^\s\"'`)\\,;]*)")
# user name with the /token suffix and no colon (requests auth tuples, webhook basic_auth)
SUFFIX_RE = re.compile(
    r"(?:(?P<concat>(?:\+=?|\.{1,2}=?|<>|&|<<|,)\s*(?:[frbu]{0,2})[\"'`])"
    r"|(?P<interp>(?:\}\}?|%s|%@|\{\}|\{\d\}|\$\w+|@[\w.\-]+\.[A-Za-z]{2,}|(?<![\w/])\w*(?:user|mail)\w*)))/token(?=[\"'`]|\\[\"']|[ \t]*$)", re.M)


def _string_prefix(text: str, pos: int) -> str:
    """Text between the opening quote of the string that contains pos and pos."""
    a, _ = _line_bounds(text, pos)
    seg = text[a:pos]
    idx = max(seg.rfind('"'), seg.rfind("'"), seg.rfind("`"))
    return seg[idx + 1:] if idx >= 0 else seg


def rule_basic_auth(text: str, ctx: bool) -> Iterator[Hit]:
    seen = set()
    for m in COLON_RE.finditer(text):
        user = m.group("user")
        prefix = _string_prefix(text, m.start())
        if "://" in prefix and "@" not in user:
            continue
        kind = _kind(user)
        emailish = kind == "email"
        if kind == "url":
            continue
        if not ctx and not emailish:
            continue
        seen.add(_line_bounds(text, m.start())[0])
        yield Hit("ZD101", m.start(), "high" if ctx else "low",
                  "" if ctx else "no other Zendesk reference in this file",
                  _is_literal_secret(m.group("secret")))
    for m in COLON_LEAD_RE.finditer(text):
        ls = _line_bounds(text, m.start())[0]
        if ls in seen or not ctx:
            continue
        seen.add(ls)
        yield Hit("ZD101", m.start(), "high", "", _is_literal_secret(m.group("secret")))
    for m in SUFFIX_RE.finditer(text):
        ls, le = _line_bounds(text, m.start())
        if ls in seen:
            continue
        line = text[ls:le]
        if m.group("interp"):
            prefix = _string_prefix(text, m.start())
            if "/" in prefix:
                continue
            expr = (prefix + m.group("interp"))[-60:]
            kind = _kind(expr)
            if m.group("interp") in ("%s", "%@", "{}") or re.fullmatch(r"\{\d\}", m.group("interp")):
                # the value is named after the string: "%s/token" % name, "{}/token".format(name)
                arg = re.search(r"[A-Za-z_][\w.]*", re.sub(r"^[\"'`)\s%.]*(?:format\s*\()?", "", text[m.end():le][:80]))
                kind = _kind(arg.group(0)) if arg else kind
            emailish = kind == "email"
            if kind == "url":
                continue
        else:
            before = text[max(ls, m.start() - 60):m.start()]
            operand = re.sub(r"[\s+.<>&?,=]+$", "", text[max(ls, m.start() - 60):m.start("concat")])
            kind = _kind(operand[-60:])
            emailish = kind == "email"
            if kind == "url" or (m.group("concat").lstrip().startswith(",") and not emailish):
                continue
        if not ctx and not emailish:
            continue
        if re.search(r"\.(?:get|post|put|delete|patch|route|use|all)\s*\(\s*[\"'`]/token", line):
            continue
        seen.add(ls)
        yield Hit("ZD101", m.start(), "high" if ctx and emailish else ("medium" if ctx else "low"),
                  "" if ctx else "no other Zendesk reference in this file")


# ---- ZD102: Authorization: Basic <base64 of email/token:xxx> ---------------------------

BASIC_RE = re.compile(r"Basic\s+([A-Za-z0-9+/]{16,}={0,2})")


def rule_basic_header(text: str, ctx: bool) -> Iterator[Hit]:
    for m in BASIC_RE.finditer(text):
        raw = m.group(1)
        try:
            dec = base64.b64decode(raw + "=" * (-len(raw) % 4), validate=True)
        except (binascii.Error, ValueError):
            continue
        if b"/token:" in dec:
            yield Hit("ZD102", m.start(), "high", "", True)


# ---- ZD2xx: client libraries --------------------------------------------------------------

ZENPY_CALL = re.compile(r"\bZenpy\s*\(")
NODE_CALL = re.compile(r"\b(?:createClient|ZendeskClient)\s*\(\s*\{")
KW_TOKEN = re.compile(r"(?<![\w.])token\s*=(?!=)\s*(?P<val>[^,)\n]*)")
KEY_TOKEN = re.compile(r"""(?<![\w.])["']?token["']?\s*(?::\s*(?P<val>[^,}\n]*)|(?=[,}\n]))""")
DICT_TOKEN = re.compile(r"""["']token["']\s*:\s*(?P<val>[^,}\n]*)""")
SUBSCRIPT_TOKEN = re.compile(r"""\[\s*["']token["']\s*\]\s*=(?!=)\s*(?P<val>[^\n]*)""")


def rule_libraries(text: str, lang: str) -> Iterator[Hit]:
    if lang == "python" and re.search(r"\bzenpy\b", text, re.I):
        found = False
        for m in ZENPY_CALL.finditer(text):
            args = _balanced(text, m.end() - 1)
            k = KW_TOKEN.search(args)
            if k:
                found = True
                yield Hit("ZD201", m.end() + k.start(), "high", "", _is_literal_secret(k.group("val")))
        if not found:
            for rx in (DICT_TOKEN, SUBSCRIPT_TOKEN):
                for k in rx.finditer(text):
                    near = text[max(0, k.start() - 300):k.end() + 300]
                    if not re.search(r"""["'](?:email|subdomain)["']""", near):
                        continue
                    yield Hit("ZD201", k.start(), "medium",
                              "credentials dict with a 'token' key in a file that uses zenpy",
                              _is_literal_secret(k.group("val")))
    if lang in ("c", "html") and re.search(r"node-zendesk", text):
        for m in NODE_CALL.finditer(text):
            body = _balanced(text, m.end() - 1)
            if re.search(r"\b(?:oauth|useOAuth)\s*:\s*true", body):
                continue
            k = KEY_TOKEN.search(body)
            if k:
                yield Hit("ZD202", m.end() + k.start(), "high", "",
                          _is_literal_secret(k.group("val") or ""))
    if lang == "ruby" and re.search(r"zendesk_api|ZendeskAPI", text):
        for m in re.finditer(r"\b(?:config|conf|cfg|c)\.token\s*=(?!=)\s*(?P<val>[^\n]*)", text):
            yield Hit("ZD203", m.start(), "high", "", _is_literal_secret(m.group("val")))
    if lang == "php" and re.search(r"zendesk", text, re.I):
        for m in re.finditer(r"setAuth\s*\(\s*[\"']basic[\"']", text):
            yield Hit("ZD204", m.start(), "high")
    if lang == "c" and re.search(r"go-zendesk", text):
        for m in re.finditer(r"\b(?:New)?APITokenCredential\b(?=\s*[({])", text):
            yield Hit("ZD205", m.start(), "high")
    if lang == "c" and re.search(r"org\.zendesk\.client", text):
        for m in re.finditer(r"\.setToken\s*\(", text):
            yield Hit("ZD206", m.start(), "high")
    if lang == "hcl":
        for m in re.finditer(r"provider\s+\"zendesk\"\s*\{", text):
            body = _balanced(text, m.end() - 1)
            k = re.search(r"(?m)^\s*token\s*=\s*(?P<val>[^\n]*)", body)
            if k:
                yield Hit("ZD207", m.end() + k.start() + len(k.group(0)) - len(k.group(0).lstrip()),
                          "high", "", _is_literal_secret(k.group("val")))


# ---- ZD301 / ZD302: names of settings that hold an API token ------------------------------

NOT_API_TOKEN = r"sunshine|smooch|oauth|access|bearer|refresh|csrf|jwt|sso|push|device|webhook|signing|widget|messaging|chat"
API_TOKEN_NAME = re.compile(
    r"(?<![A-Za-z0-9])(?P<name>(?:zendesk|zd)[A-Za-z0-9_.\-]{0,40}?api[_.\-]?(?:token|key))(?![A-Za-z0-9])"
    r"(?P<assign>\s*[\"']?\s*[:=]\s*(?P<val>[^\s,;#]*))?", re.I)
PLAIN_TOKEN_NAME = re.compile(
    r"(?<![A-Za-z0-9])(?P<name>(?:zendesk|zd)[_.\-]?token)(?![A-Za-z0-9_.\-]*[A-Za-z0-9])"
    r"(?P<assign>\s*[\"']?\s*[:=]\s*(?P<val>[^\s,;#]*))?", re.I)
GENERIC_KEY = re.compile(
    r"(?m)^\s*-?\s*[\"']?(?P<name>api[_\-]?token|apiToken)[\"']?\s*[:=]\s*(?P<val>[^\s,;#]*)")


OTHER_PRODUCT = re.compile(r"sunshine|smooch", re.I)


def _parent_key(text: str, pos: int) -> str:
    """Nearest less-indented line above pos (the parent key in YAML-like config)."""
    a, b = _line_bounds(text, pos)
    indent = len(text[a:b]) - len(text[a:b].lstrip())
    for line in reversed(text[max(0, a - 2000):a].split("\n")):
        if line.strip() and len(line) - len(line.lstrip()) < indent:
            return line
    return ""


def rule_names(text: str, lang: str, ctx: bool, path_ctx: bool) -> Iterator[Hit]:
    for m in API_TOKEN_NAME.finditer(text):
        if re.search(NOT_API_TOKEN, m.group("name"), re.I):
            continue
        if lang in ("conf", "json", "hcl") and OTHER_PRODUCT.search(_parent_key(text, m.start())):
            continue  # Sunshine Conversations keys are not part of this change
        yield Hit("ZD301", m.start(), "medium", "", _is_literal_secret(m.group("val") or ""))
    for m in PLAIN_TOKEN_NAME.finditer(text):
        yield Hit("ZD302", m.start(), "low", "", _is_literal_secret(m.group("val") or ""))
    if lang in ("conf", "json", "hcl") and ctx:
        for m in GENERIC_KEY.finditer(text):
            near = text[max(0, m.start() - 400):m.end() + 80]
            if path_ctx or CTX_RE.search(near):
                yield Hit("ZD302", m.start("name"), "low", "", _is_literal_secret(m.group("val")))


# ---- ZD401: Help Center theme manifest ---------------------------------------------------


def rule_theme_manifest(raw: str) -> Iterator[Hit]:
    try:
        data = json.loads(raw)
    except ValueError:
        return
    if not isinstance(data, dict) or "api_version" not in data or "settings" not in data:
        return
    ver = data.get("api_version")
    if isinstance(ver, int) and not isinstance(ver, bool) and 1 <= ver <= 3:
        m = re.search(r"\"api_version\"\s*:", raw)
        yield Hit("ZD401", m.start() if m else 0, "high", f"api_version is {ver}")


# ---- ZD501: Incremental APIs --------------------------------------------------------------

INCR_RE = re.compile(
    r"/api/v2/(?:help_center/|chat/|channels/voice/stats/)?incremental/[a-z_]+"
    r"|(?<![\w/])incremental/(?:tickets|users|organizations|ticket_events|ticket_metric_events|"
    r"routing|custom_objects|chats)\b")
INCR_LIB_RE = re.compile(
    r"\.(?:tickets|users|organizations|ticket_events|ticket_metric_events|chats|calls)"
    r"\.(?:incremental\w*|export\w*)\s*\(")


def rule_incremental(text: str, lang: str, ctx: bool) -> Iterator[Hit]:
    if not ctx or lang in ("json", "conf", "ipynb", "hcl"):
        return
    for m in INCR_RE.finditer(text):
        yield Hit("ZD501", m.start(), "low")
    if re.search(r"zenpy|node-zendesk", text):
        for m in INCR_LIB_RE.finditer(text):
            yield Hit("ZD501", m.start(), "low")


def run_rules(text: str, raw: str, lang: str, path: str, name: str) -> list:
    """Run every rule on one file. text is comment-free; raw is the original."""
    if lang in ("conf", "json") and OPENAPI_RE.search(raw[:3000]):
        return []  # API description files are documentation, not usage
    path_ctx = "zendesk" in path.lower()
    ctx = path_ctx or bool(CTX_RE.search(raw))
    hits = list(rule_basic_header(text, ctx))
    if name == "manifest.json":
        hits += rule_theme_manifest(raw)
    hits += rule_basic_auth(text, ctx)
    hits += rule_libraries(text, lang)
    hits += rule_names(text, lang, ctx, path_ctx)
    hits += rule_incremental(text, lang, ctx)
    return hits
