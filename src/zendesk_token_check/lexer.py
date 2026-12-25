"""Blank out comments (and Python docstrings) while keeping line numbers.

The scanner must not report things that are only written in comments or docs,
so every rule runs on the text this module returns. Strings are kept.
"""

from __future__ import annotations

import io
import os
import tokenize
from dataclasses import dataclass
from typing import Optional


@dataclass(frozen=True)
class Family:
    line: tuple = ()            # line comment markers
    block: tuple = ()           # (open, close) pairs
    quotes: tuple = ('"', "'")
    multiline: tuple = ()       # quotes whose strings may span lines
    triple: bool = False        # Python-style triple quotes
    hash_needs_space: bool = False  # '#' starts a comment only at a word start
    value_quotes: bool = False  # quotes open a string only at a value start
    line_start_only: tuple = ()  # markers that count only at the line start


C = Family(line=("//",), block=(("/*", "*/"),), quotes=('"', "'", "`"), multiline=("`",))
PHP = Family(line=("//", "#"), block=(("/*", "*/"),), multiline=('"', "'"))
HCL = Family(line=("//", "#"), block=(("/*", "*/"),))
RUBY = Family(line=("#",), block=(("\n=begin", "\n=end"),), quotes=('"', "'", "`"),
              multiline=('"', "'", "`"))
SHELL = Family(line=("#",), quotes=('"', "'", "`"), multiline=('"', "'", "`"),
               hash_needs_space=True)
CONF = Family(line=("#",), hash_needs_space=True, value_quotes=True, line_start_only=(";",))
PY_FALLBACK = Family(line=("#",), triple=True)
HTML = Family(block=(("<!--", "-->"), ("/*", "*/")), quotes=('"', "'", "`"), multiline=("`",),
              line_start_only=("//",))
NONE = Family(quotes=())

EXT = {}
for _e in "js jsx mjs cjs ts tsx mts cts java kt kts go cs scala swift groovy gradle dart rs c cc cpp h".split():
    EXT[_e] = ("c", C)
for _e in "rb rake gemspec ru erb".split():
    EXT[_e] = ("ruby", RUBY)
for _e in "sh bash zsh ksh fish mk ps1 bats".split():
    EXT[_e] = ("shell", SHELL)
for _e in "yml yaml toml ini cfg conf properties env envrc".split():
    EXT[_e] = ("conf", CONF)
for _e in "tf tfvars hcl".split():
    EXT[_e] = ("hcl", HCL)
for _e in "html htm hbs vue svelte".split():
    EXT[_e] = ("html", HTML)
EXT["php"] = ("php", PHP)
EXT["py"] = ("python", PY_FALLBACK)
EXT["pyw"] = ("python", PY_FALLBACK)
EXT["json"] = ("json", NONE)
EXT["ipynb"] = ("ipynb", NONE)

NAMES = {
    "dockerfile": ("shell", SHELL), "makefile": ("shell", SHELL), "gnumakefile": ("shell", SHELL),
    "gemfile": ("ruby", RUBY), "rakefile": ("ruby", RUBY), "jenkinsfile": ("c", C),
    "procfile": ("shell", SHELL),
}
SHEBANG = (("python", ("python", PY_FALLBACK)), ("ruby", ("ruby", RUBY)), ("node", ("c", C)),
           ("sh", ("shell", SHELL)), ("php", ("php", PHP)))


def detect(path: str, head: str = "") -> Optional[tuple]:
    """Return (language, Family) for a path, or None when the file is not scanned."""
    name = os.path.basename(path).lower()
    if name in NAMES:
        return NAMES[name]
    if name.startswith(".env") or name.endswith(".env") or ".env." in name:
        return ("conf", CONF)
    if name.startswith("dockerfile.") or name.endswith(".dockerfile"):
        return ("shell", SHELL)
    if "." in name:
        return EXT.get(name.rsplit(".", 1)[1])
    if head.startswith("#!"):
        first = head.split("\n", 1)[0]
        for key, fam in SHEBANG:
            if key in first:
                return fam
    return None


def _blank(chunk: str) -> str:
    return "".join(ch if ch == "\n" else " " for ch in chunk)


def strip_generic(text: str, fam: Family) -> str:
    out = []
    i, n = 0, len(text)
    ls = 0            # index where the current line starts
    blank_so_far = True  # only whitespace seen on this line
    while i < n:
        ch = text[i]
        if ch == "\n":
            out.append(ch); i += 1; ls = i; blank_so_far = True
            continue
        hit = False
        for op, cl in fam.block:
            if op.startswith("\n"):  # marker valid only in column 0 (Ruby =begin/=end)
                if i == ls and text.startswith(op[1:], i):
                    end = text.find(cl, i)
                    end = n if end < 0 else text.find("\n", end + 1)
                    end = n if end < 0 else end
                    out.append(_blank(text[i:end])); i = end; hit = True
                    break
            elif text.startswith(op, i):
                end = text.find(cl, i + len(op))
                end = n if end < 0 else end + len(cl)
                out.append(_blank(text[i:end])); i = end; hit = True
                break
        if not hit:
            for mk in fam.line + fam.line_start_only:
                if not text.startswith(mk, i):
                    continue
                if mk in fam.line_start_only and mk not in fam.line and not blank_so_far:
                    continue
                if mk == "#" and fam.hash_needs_space and i > ls and not text[i - 1].isspace():
                    continue
                if mk == "//" and i > 0 and text[i - 1] == ":":
                    continue  # scheme://host written outside a string
                end = text.find("\n", i)
                end = n if end < 0 else end
                out.append(_blank(text[i:end])); i = end; hit = True
                break
        if hit:
            nl = text.rfind("\n", 0, i)
            if nl + 1 != ls:
                ls = nl + 1
                blank_so_far = text[ls:i].strip() == ""
            continue
        if ch in fam.quotes:
            opens = True
            if fam.value_quotes:
                prev = text[ls:i].rstrip(" \t")[-1:]
                opens = prev in ("", ":", "=", "[", ",", "-", "{", "(")
            if opens:
                q = ch * 3 if fam.triple and text.startswith(ch * 3, i) else ch
                multi = len(q) == 3 or ch in fam.multiline
                j = i + len(q)
                while j < n:
                    if text[j] == "\\" and j + 1 < n:
                        j += 2
                        continue
                    if text.startswith(q, j):
                        j += len(q)
                        break
                    if text[j] == "\n" and not multi:
                        break
                    j += 1
                out.append(text[i:j])
                nl = text.rfind("\n", i, j)
                if nl >= 0:
                    ls = nl + 1
                i = j
                blank_so_far = False
                continue
        if not ch.isspace():
            blank_so_far = False
        out.append(ch)
        i += 1
    return "".join(out)


def strip_python(text: str) -> str:
    """Blank comments and docstrings using the real tokenizer; fall back if it fails."""
    lines = text.split("\n")
    spans = []
    try:
        toks = list(tokenize.generate_tokens(io.StringIO(text).readline))
    except (tokenize.TokenError, SyntaxError, IndentationError, ValueError):
        return strip_generic(text, PY_FALLBACK)
    skip = (tokenize.NL, tokenize.COMMENT)
    stmt_start = (tokenize.NEWLINE, tokenize.INDENT, tokenize.DEDENT)
    prev = None
    sig = [t for t in toks if t.type not in skip]
    nxt = {id(t): (sig[k + 1] if k + 1 < len(sig) else None) for k, t in enumerate(sig)}
    for t in toks:
        if t.type == tokenize.COMMENT:
            spans.append((t.start, t.end))
            continue
        if t.type == tokenize.NL:
            continue
        if t.type == tokenize.STRING and (prev is None or prev.type in stmt_start):
            after = nxt.get(id(t))
            if after is None or after.type in (tokenize.NEWLINE, tokenize.ENDMARKER):
                spans.append((t.start, t.end))
        prev = t
    for (r1, c1), (r2, c2) in spans:
        for r in range(r1, r2 + 1):
            if r - 1 >= len(lines):
                break
            ln = lines[r - 1]
            a = c1 if r == r1 else 0
            b = c2 if r == r2 else len(ln)
            lines[r - 1] = ln[:a] + " " * (b - a) + ln[b:]
    return "\n".join(lines)


def strip_comments(text: str, lang: str, fam: Family) -> str:
    if lang == "python":
        return strip_python(text)
    if lang in ("json", "ipynb"):
        return text
    return strip_generic(text, fam)
