"""Walk a directory, run the rules, and build masked findings."""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, asdict
from typing import Iterable, Optional

from .lexer import PY_FALLBACK, detect, strip_comments
from .rules import RULES, run_rules, _is_literal_secret

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "vendor", "bower_components", ".venv", "venv", "env",
    "site-packages", "__pycache__", ".tox", ".mypy_cache", ".pytest_cache", "dist", "build",
    "target", ".terraform", ".next", ".nuxt", "coverage", ".idea", ".gradle", "Pods",
}
SKIP_FILES = {
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "pipfile.lock",
    "composer.lock", "gemfile.lock", "cargo.lock", "go.sum", "uv.lock",
}
MAX_BYTES = 2_000_000
IGNORE_MARK = "zendesk-token-check: ignore"
ORDER = {"high": 0, "medium": 1, "low": 2}


@dataclass
class Finding:
    rule: str
    title: str
    confidence: str
    file: str
    line: int
    cell: Optional[int]
    snippet: str
    hardcoded_secret: bool
    note: Optional[str]
    deadline: str
    fix: str
    docs: str


# ---- masking: a token value must never reach the output ----------------------------------

_VAR_START = ("$", "{", "#", "%", "<", "(")


def _mask_value(m: re.Match) -> str:
    val = m.group("v")
    return m.group(0).replace(val, "****") if _is_literal_secret(val) else m.group(0)


def mask(line: str) -> str:
    """Hide anything in a source line that could be a secret or an email address."""
    s = line.strip()
    s = re.sub(r"(Basic\s+)[A-Za-z0-9+/]{16,}={0,2}", r"\1****", s)
    s = re.sub(r"(/token:)(?P<v>[^\s\"'`)\\,;]+)",
               lambda m: m.group(1) + (m.group("v") if m.group("v").startswith(_VAR_START) else "****"), s)
    s = re.sub(r"(?i)(?:token|secret|password|passwd|key)[\"']?\s*[:=]\s*[\"'`]?(?P<v>[A-Za-z0-9_\-+/=]{12,})",
               _mask_value, s)

    def generic(m: re.Match) -> str:
        run = m.group(0)
        for seg in re.split(r"[_\-/+.=]", run):
            if len(seg) >= 20 and re.search(r"\d", seg) and re.search(r"[A-Za-z]", seg):
                return "****"
        return run

    s = re.sub(r"[A-Za-z0-9+/_\-=.]{24,}", generic, s)
    s = re.sub(r"\b([A-Za-z0-9])[A-Za-z0-9._%+\-]*@([A-Za-z0-9\-]+\.[A-Za-z0-9.\-]*[A-Za-z])", r"\1***@\2", s)
    return s if len(s) <= 180 else s[:177] + "..."


_SECRET_SPOTS = (
    re.compile(r"/token:(?P<v>[^\s\"'`)\\,;]+)"),
    re.compile(r"/token[\"'`]\s*,\s*[\"'`](?P<v>[^\"'`\s]+)"),   # ("email/token", "value")
    re.compile(r"(?i:token|secret|password|passwd|key)[\"']?\s*[:=]\s*[\"'`]?(?P<v>[A-Za-z0-9_\-+/=]{16,})"),
)


def has_literal_secret(line: str) -> bool:
    """True when a real-looking secret value (not a variable or placeholder) is typed on the line."""
    return any(_is_literal_secret(m.group("v")) for rx in _SECRET_SPOTS for m in rx.finditer(line))


# ---- one file --------------------------------------------------------------------------------


def _findings_for(text_raw: str, lang: str, fam, rel: str, name: str, cell: Optional[int] = None) -> list:
    clean = strip_comments(text_raw, lang, fam)
    raw_lines = text_raw.split("\n")
    out, seen = [], set()
    for h in run_rules(clean, text_raw, lang, rel, name):
        line_no = clean.count("\n", 0, h.offset) + 1
        raw_line = raw_lines[line_no - 1] if line_no - 1 < len(raw_lines) else ""
        if IGNORE_MARK in raw_line:
            continue
        key = (line_no, h.rule)
        if key in seen:
            continue
        seen.add(key)
        r = RULES[h.rule]
        snippet = mask(raw_line)
        hard = h.hardcoded or (h.rule != "ZD501" and has_literal_secret(raw_line))
        out.append(Finding(h.rule, r.title, h.confidence, rel, line_no, cell, snippet,
                           hard, h.note or None, r.deadline, r.fix, r.docs))
    # A line already explained by a specific rule does not also need the naming rules.
    specific = {f.line for f in out if f.rule not in ("ZD301", "ZD302", "ZD501")}
    out = [f for f in out if f.rule not in ("ZD301", "ZD302") or f.line not in specific]
    named = {f.line for f in out if f.rule == "ZD301"}
    return [f for f in out if f.rule != "ZD302" or f.line not in named]


def scan_text(text: str, rel: str) -> list:
    """Scan one file's content. rel is the path shown in the report."""
    det = detect(rel, text[:200])
    if det is None:
        return []
    lang, fam = det
    name = os.path.basename(rel).lower()
    if lang == "ipynb":
        try:
            nb = json.loads(text)
            cells = nb.get("cells", []) if isinstance(nb, dict) else []
        except ValueError:
            return []
        out = []
        for idx, c in enumerate(cells, 1):
            if not isinstance(c, dict) or c.get("cell_type") != "code":
                continue
            src = c.get("source", "")
            src = "".join(src) if isinstance(src, list) else str(src)
            # notebook magics are not Python; neutralise them so the tokenizer still works
            src = "\n".join("" if ln.lstrip().startswith(("%", "!")) and "token" not in ln else ln
                            for ln in src.split("\n"))
            out += _findings_for(src, "python", PY_FALLBACK, rel, name, idx)
        return out
    return _findings_for(text, lang, fam, rel, name)


def iter_files(root: str) -> Iterable[str]:
    if os.path.isfile(root):
        yield root
        return
    for base, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for f in sorted(files):
            low = f.lower()
            if low in SKIP_FILES or low.endswith((".min.js", ".map", ".min.css")):
                continue
            yield os.path.join(base, f)


def scan_paths(paths: Iterable[str]) -> tuple:
    """Return (findings, number of files read)."""
    findings, count = [], 0
    for root in paths:
        root_abs = os.path.abspath(root)
        anchor = root_abs if os.path.isdir(root_abs) else os.path.dirname(root_abs)
        for fp in iter_files(root_abs):
            try:
                if os.path.islink(fp) or os.path.getsize(fp) > MAX_BYTES:
                    continue
                with open(fp, "rb") as fh:
                    blob = fh.read()
            except OSError:
                continue
            if b"\0" in blob[:4096]:
                continue
            text = blob.decode("utf-8", errors="replace").replace("\r\n", "\n")
            rel = os.path.relpath(fp, anchor).replace(os.sep, "/")
            if detect(rel, text[:200]) is None:
                continue
            count += 1
            findings += scan_text(text, rel)
    findings.sort(key=lambda f: (ORDER[f.confidence], f.file, f.cell or 0, f.line, f.rule))
    return findings, count


def to_dict(f: Finding) -> dict:
    return asdict(f)
