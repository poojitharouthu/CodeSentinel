import json
import sys

from analysis.recommendations import RULE_INFO
from .common import ToolFailure, ToolSkipped, make_finding, norm_path, read_snippet, run_tool

CATEGORY_MAP = {
    "B307": "eval", "B102": "exec", "B301": "pickle", "B302": "pickle",
    "B506": "yaml-load", "B501": "ssl-verify", "B324": "weak-hash", "B303": "weak-hash",
    "B602": "shell", "B604": "shell", "B605": "shell", "B201": "debug-mode",
    "B608": "sql-injection", "B105": "secret", "B106": "secret", "B107": "secret",
    "B306": "tempfile",
}


def scan(root, py_files, req_files, workdir):
    if not py_files:
        raise ToolSkipped("No Python files to analyse.")
    proc = run_tool([sys.executable, "-m", "bandit", "-r", ".", "-f", "json", "-q", "-s", "B101"], cwd=root)
    try:
        data = json.loads(proc.stdout)               # bandit exits 1 when it finds issues; that's normal
    except ValueError:
        raise ToolFailure((proc.stderr or "Bandit produced no JSON output.").strip()[-300:])

    findings = []
    for r in data.get("results", []):
        rel = norm_path(r.get("filename", ""))
        test_id = r.get("test_id", "")
        category = CATEGORY_MAP.get(test_id, test_id)
        info = RULE_INFO.get(category)
        cwe = (r.get("issue_cwe") or {}).get("id")
        findings.append(make_finding(
            title=info["title"] if info else (r.get("issue_text") or test_id)[:120],
            severity=r.get("issue_severity", "MEDIUM"), confidence=r.get("issue_confidence", "MEDIUM"),
            file=rel, line=r.get("line_number", 0),
            description=f"Bandit {test_id}: {r.get('issue_text', '')}",
            cwe=f"CWE-{cwe}" if cwe else "", scanner="Bandit", category=category,
            snippet=read_snippet(root, rel, r.get("line_number", 0))))
    return findings