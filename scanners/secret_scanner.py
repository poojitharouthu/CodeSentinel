import json
import math
import os
import re
import sys
from collections import Counter

from .common import (KNOWN_PATTERNS, SECRET_NAME, ToolFailure, ToolSkipped, make_finding,
                     norm_path, read_snippet, redact_line, run_tool)

CUSTOM = "Custom Secret Scanner"
ASSIGN_RE = re.compile(r"""^\s*(?:self\.)?([A-Za-z_][A-Za-z0-9_]*)\s*(?::\s*[\w\[\], .]+)?=\s*(["'])(.*?)\2""")
DICT_RE = re.compile(r"""["']([A-Za-z_][A-Za-z0-9_\-]*)["']\s*:\s*(["'])(.*?)\2""")
NOT_SECRET_SUFFIX = re.compile(r"_(len|length|url|uri|field|file|path|expir\w*|header|name|type|prefix|label|endpoint|env|var)$")
PLACEHOLDER = re.compile(r"(example|placeholder|changeme|change_me|your[_-]|xxx|dummy|sample|test|fake|todo|<.*>|\*{3,}|\.\.\.)", re.I)


def entropy(text):
    if not text:
        return 0.0
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in Counter(text).values())


def classify(name, value):
    """Return (severity, confidence) or None when the assignment is not a plausible secret."""
    lname = name.lower()
    if not SECRET_NAME.search(lname) or NOT_SECRET_SUFFIX.search(lname):
        return None
    if len(value) < 4 or value.startswith(("$", "{", "%")) or "os.environ" in value:
        return None
    if PLACEHOLDER.search(value):
        return "LOW", "LOW"                            # dummy/test values: reduced severity
    if len(value) >= 16 and entropy(value) >= 3.5:
        return "HIGH", "HIGH"
    return "HIGH", "MEDIUM"


def scan_custom(root, py_files, req_files, workdir):
    if not py_files:
        raise ToolSkipped("No Python files to analyse.")
    findings = []
    for rel in py_files:
        with open(os.path.join(root, rel), "r", encoding="utf-8", errors="replace") as fh:
            lines = fh.read().splitlines()
        for no, line in enumerate(lines, 1):
            if len(line) > 2000:
                continue
            snippet = redact_line(line.strip())[:200]

            known = next(((label, sev) for label, pat, sev in KNOWN_PATTERNS if pat.search(line)), None)
            if known:
                findings.append(make_finding(
                    title=f"Exposed {known[0]}", severity=known[1], confidence="HIGH", file=rel, line=no,
                    description=f"A value matching the format of a {known[0].lower()} was found. The value is masked.",
                    scanner=CUSTOM, category="secret", snippet=snippet))
                continue

            for pattern in (ASSIGN_RE, DICT_RE):
                m = pattern.search(line)
                if not m:
                    continue
                verdict = classify(m.group(1), m.group(3))
                if verdict:
                    note = " It looks like a placeholder or test value, so severity is reduced." if verdict[0] == "LOW" else ""
                    findings.append(make_finding(
                        title="Potential hardcoded credential", severity=verdict[0], confidence=verdict[1],
                        file=rel, line=no, scanner=CUSTOM, category="secret", snippet=snippet,
                        description=f"'{m.group(1)}' is assigned a literal string. The value is masked in this report.{note}"))
                break
    return findings


def scan_detect_secrets(root, py_files, req_files, workdir):
    if not py_files:
        raise ToolSkipped("No Python files to analyse.")
    proc = run_tool([sys.executable, "-m", "detect_secrets", "scan", "--all-files", "."], cwd=root)
    try:
        data = json.loads(proc.stdout)
    except ValueError:
        raise ToolFailure((proc.stderr or "detect-secrets produced no JSON output.").strip()[-300:])

    findings = []
    for fname, items in data.get("results", {}).items():
        rel = norm_path(fname)
        for it in items:
            kind = it.get("type", "Secret")
            line = it.get("line_number", 0)
            findings.append(make_finding(
                title=f"Possible secret: {kind}", severity="MEDIUM",
                confidence="LOW" if "High Entropy" in kind else "MEDIUM", file=rel, line=line,
                description=f"detect-secrets flagged a '{kind}'. The value is not shown.",
                scanner="detect-secrets", category="secret", snippet=read_snippet(root, rel, line)))
    return findings