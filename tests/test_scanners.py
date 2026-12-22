import os
import tempfile

from analysis.normalizer import normalize
from scanners import ast_scanner, secret_scanner

VULN = '''
import subprocess
API_KEY = "example-placeholder-secret"
def a(x): return eval(x)
def b(c): subprocess.call(c, shell=True)
'''
CLEAN = '''
def total(p, q):
    if p < 0 or q < 0:
        raise ValueError("bad")
    return p * q
'''


def _scan(code):
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, "a.py"), "w") as fh:
            fh.write(code)
        return (ast_scanner.scan(d, ["a.py"], [], d),
                secret_scanner.scan_custom(d, ["a.py"], [], d))


def test_vulnerable_code_is_flagged():
    ast_f, secret_f = _scan(VULN)
    cats = {f["category"] for f in ast_f}
    assert "eval" in cats and "shell" in cats
    assert any(f["category"] == "secret" for f in secret_f)


def test_clean_code_has_no_findings():
    ast_f, secret_f = _scan(CLEAN)
    assert ast_f == [] and secret_f == []


def test_syntax_error_is_reported_not_crashed():
    ast_f, _ = _scan("def broken(:\n")
    assert ast_f[0]["category"] == "parse-error"


def test_duplicates_merge_but_keep_both_scanners():
    base = {"title": "Use of eval()", "severity": "HIGH", "confidence": "HIGH", "file": "a.py",
            "line": 3, "description": "x", "category": "eval"}
    result = normalize([{**base, "scanner": "Bandit"}, {**base, "scanner": "Custom AST Scanner"}])
    assert len(result) == 1
    assert "Bandit" in result[0]["scanner"] and "Custom AST Scanner" in result[0]["scanner"]