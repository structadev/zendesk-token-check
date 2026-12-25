"""Command line entry point and report formats."""

from __future__ import annotations

import argparse
import csv
import io
import datetime as _dt
import json
import sys
from collections import Counter

from . import __version__
from .rules import RULES
from .scanner import ORDER, scan_paths, to_dict

DEADLINE = _dt.date(2027, 4, 30)


def _where(f) -> str:
    return f"{f.file}:{f.line}" if f.cell is None else f"{f.file}:cell {f.cell}:{f.line}"


def build_report(findings, files: int) -> dict:
    return {
        "tool": "zendesk-token-check",
        "version": __version__,
        "api_token_deadline": DEADLINE.isoformat(),
        "scanned_files": files,
        "summary": {
            "total": len(findings),
            "hardcoded_secrets": sum(1 for f in findings if f.hardcoded_secret),
            "by_confidence": {k: sum(1 for f in findings if f.confidence == k) for k in ORDER},
            "by_rule": dict(sorted(Counter(f.rule for f in findings).items())),
        },
        "findings": [to_dict(f) for f in findings],
    }


def render_text(findings, files: int, today: _dt.date) -> str:
    out = []
    days = (DEADLINE - today).days
    left = f"{days} days left" if days >= 0 else "deadline passed"
    out.append(f"zendesk-token-check {__version__}: Zendesk API tokens stop working on {DEADLINE} ({left}).")
    out.append(f"Scanned {files} files, {len(findings)} findings.")
    if not findings:
        out.append("No API-token authentication found in code or config.")
        out.append("This does not cover tokens used by tools outside this folder; "
                   "also check Admin Center > Apps and integrations > APIs > API tokens.")
        return "\n".join(out)
    by_rule = {}
    for f in findings:
        by_rule.setdefault(f.rule, []).append(f)
    for rule in sorted(by_rule, key=lambda r: (min(ORDER[f.confidence] for f in by_rule[r]), r)):
        r = RULES[rule]
        out.append("")
        out.append(f"{rule}  {r.title}  [stops {r.deadline}]")
        for f in by_rule[rule]:
            flag = "  !! token value is written in the file: revoke it" if f.hardcoded_secret else ""
            note = f"  ({f.note})" if f.note else ""
            out.append(f"  {f.confidence:<6} {_where(f)}{note}{flag}")
            out.append(f"         {f.snippet}")
        out.append(f"  Fix:  {r.fix}")
        out.append(f"  Docs: {r.docs}")
    hard = sum(1 for f in findings if f.hardcoded_secret)
    if hard:
        out.append("")
        out.append(f"{hard} finding(s) have a token value written in the file. Values are masked here; "
                   "revoke those tokens in Admin Center.")
    return "\n".join(out)


def render_markdown(findings, files: int) -> str:
    out = ["# Zendesk API token check", "",
           f"Zendesk permanently deactivates all API tokens on **{DEADLINE}**. Code that still signs in "
           "with an API token gets `401` from that day, including jobs that run rarely and would only "
           "fail on their next run.", "",
           f"Scanned {files} files, **{len(findings)} findings**.", ""]
    if not findings:
        out.append("No API-token authentication found in code or config.")
        return "\n".join(out)
    hard = sum(1 for f in findings if f.hardcoded_secret)
    out += ["| Confidence | Findings |", "|---|---|"]
    out += [f"| {k} | {sum(1 for f in findings if f.confidence == k)} |" for k in ORDER]
    if hard:
        out += ["", f"**{hard} finding(s) have a token value written in the file.** The values are masked "
                    "in this report; revoke those tokens in Admin Center."]
    out += ["", "## Findings by file", ""]
    by_file = {}
    for f in findings:
        by_file.setdefault(f.file, []).append(f)
    for name in sorted(by_file):
        out += [f"### `{name}`", "", "| Line | Confidence | Rule | Code (secrets masked) | Stops |",
                "|---|---|---|---|---|"]
        for f in sorted(by_file[name], key=lambda x: (x.cell or 0, x.line, x.rule)):
            snip = f.snippet.replace("|", "\\|").replace("`", "'")
            warn = " **token in file**" if f.hardcoded_secret else ""
            where = f.line if f.cell is None else f"cell {f.cell}, {f.line}"
            out.append(f"| {where} | {f.confidence} | {f.rule} | `{snip}`{warn} | {f.deadline} |")
        out.append("")
    out += ["## What to change", ""]
    for rule in sorted({f.rule for f in findings}):
        r = RULES[rule]
        out.append(f"- **{rule} {r.title}** ({sum(1 for f in findings if f.rule == rule)}): {r.fix} "
                   f"([docs]({r.docs}))")
    out += ["", "Confidence: high is a known API-token pattern, medium is a setting that names an API token, "
                "low needs a human look. This report covers only the scanned files."]
    return "\n".join(out)


def render_csv(findings) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["confidence", "rule", "title", "file", "line", "cell", "code_masked",
                "token_written_in_file", "stops_on", "replacement", "docs"])
    for f in findings:
        w.writerow([f.confidence, f.rule, f.title, f.file, f.line, "" if f.cell is None else f.cell,
                    f.snippet, "yes" if f.hardcoded_secret else "no", f.deadline, f.fix, f.docs])
    return buf.getvalue().rstrip("\n")


def main(argv=None) -> int:
    p = argparse.ArgumentParser(
        prog="zendesk-token-check",
        description="Find Zendesk API-token authentication in code and config (tokens stop working on "
                    "2027-04-30) and show the OAuth replacement. Works offline; reads files only.")
    p.add_argument("paths", nargs="*", default=["."], help="files or folders to scan (default: .)")
    p.add_argument("--format", choices=("text", "json", "markdown", "csv"), default="text")
    p.add_argument("--min-confidence", choices=("high", "medium", "low"), default="low",
                   help="hide findings below this confidence (default: low = show all)")
    p.add_argument("--skip-rule", action="append", default=[], metavar="ID",
                   help="do not report this rule (repeatable), e.g. --skip-rule ZD501")
    p.add_argument("--output", "-o", metavar="FILE", help="write the report to FILE instead of stdout")
    p.add_argument("--exit-zero", action="store_true", help="always exit 0")
    p.add_argument("--list-rules", action="store_true", help="print the rules and exit")
    p.add_argument("--version", action="version", version=__version__)
    a = p.parse_args(argv)

    if a.list_rules:
        for r in RULES.values():
            print(f"{r.id}  [{r.deadline}]  {r.title}")
        return 0
    unknown = [r for r in a.skip_rule if r.upper() not in RULES]
    if unknown:
        p.error(f"unknown rule id: {', '.join(unknown)}")
    import os
    missing = [x for x in a.paths if not os.path.exists(x)]
    if missing:
        print(f"error: path not found: {', '.join(missing)}", file=sys.stderr)
        return 2

    findings, files = scan_paths(a.paths)
    skip = {r.upper() for r in a.skip_rule}
    findings = [f for f in findings if ORDER[f.confidence] <= ORDER[a.min_confidence] and f.rule not in skip]

    if a.format == "json":
        text = json.dumps(build_report(findings, files), indent=2)
    elif a.format == "csv":
        text = render_csv(findings)
    elif a.format == "markdown":
        text = render_markdown(findings, files)
    else:
        text = render_text(findings, files, _dt.date.today())
    if a.output:
        with open(a.output, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
    else:
        print(text)
    blocking = any(f.confidence in ("high", "medium") for f in findings)
    return 1 if blocking and not a.exit_zero else 0


if __name__ == "__main__":
    raise SystemExit(main())
