import os
import re
import subprocess

from config import Config


class ToolFailure(Exception):
    """A scanner could not complete."""


class ToolSkipped(Exception):
    """A scanner had nothing to do. May still carry findings."""

    def __init__(self, message, findings=None):
        super().__init__(message)
        self.findings = findings or []


def run_tool(args, cwd, timeout=None):
    """Run an external tool: list args, no shell, with a timeout."""
    try:
        return subprocess.run(
            args, cwd=cwd, capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=timeout or Config.SCANNER_TIMEOUT, shell=False,
            env={**os.environ, "PYTHONIOENCODING": "utf-8"},
        )
    except subprocess.TimeoutExpired:
        raise ToolFailure("The tool timed out.")
    except OSError as exc:
        raise ToolFailure(f"Could not start the tool: {exc}")


def make_finding(**kw):
    base = {
        "title": "", "severity": "MEDIUM", "confidence": "MEDIUM", "file": "", "line": 0,
        "description": "", "impact": "", "recommendation": "", "cwe": "",
        "scanner": "", "category": "", "snippet": "",
    }
    base.update(kw)
    return base


def norm_path(path):
    return os.path.normpath(path).replace("\\", "/")


# ---------- secret redaction ----------
SECRET_NAME = re.compile(
    r"(passw(or)?d|passwd|pwd|secret|token|api[_-]?key|apikey|auth[_-]?key|credential|"
    r"private[_-]?key|access[_-]?key|client[_-]?secret)", re.I)

KNOWN_PATTERNS = [
    ("AWS access key", re.compile(r"AKIA[0-9A-Z]{16}"), "CRITICAL"),
    ("GitHub token", re.compile(r"gh[pousr]_[A-Za-z0-9]{36,}"), "HIGH"),
    ("Google API key", re.compile(r"AIza[0-9A-Za-z\-_]{35}"), "HIGH"),
    ("Slack token", re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"), "HIGH"),
    ("OpenAI-style API key", re.compile(r"sk-[A-Za-z0-9_\-]{20,}"), "HIGH"),
    ("Private key block", re.compile(r"-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"), "CRITICAL"),
]

_STRING_LIT = re.compile(r"""(["'])(?:(?!\1).){4,}\1""")


def redact_line(line):
    """Mask string literals on lines that look like they hold secrets."""
    if SECRET_NAME.search(line) or any(p.search(line) for _, p, _ in KNOWN_PATTERNS):
        return _STRING_LIT.sub(lambda m: m.group(1) + "********" + m.group(1), line)
    return line


def read_snippet(root, rel, line):
    try:
        with open(os.path.join(root, rel), "r", encoding="utf-8", errors="replace") as fh:
            for i, text in enumerate(fh, 1):
                if i == line:
                    return redact_line(text.strip())[:200]
    except OSError:
        pass
    return ""