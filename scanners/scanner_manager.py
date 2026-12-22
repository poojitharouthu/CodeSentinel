from . import ast_scanner, bandit_scanner, dependency_scanner, secret_scanner
from .common import ToolFailure, ToolSkipped

TOOLS = [
    ("Bandit", bandit_scanner.scan),
    ("Custom AST Scanner", ast_scanner.scan),
    ("Custom Secret Scanner", secret_scanner.scan_custom),
    ("detect-secrets", secret_scanner.scan_detect_secrets),
    ("pip-audit", dependency_scanner.scan),
]


def run_all(root, py_files, req_files, workdir):
    findings, results = [], []
    for name, func in TOOLS:
        try:
            findings.extend(func(root, py_files, req_files, workdir))
            results.append({"tool_name": name, "status": "Success", "error_message": ""})
        except ToolSkipped as exc:
            findings.extend(exc.findings)
            results.append({"tool_name": name, "status": "Skipped", "error_message": str(exc)})
        except ToolFailure as exc:
            results.append({"tool_name": name, "status": "Failed", "error_message": str(exc)})
        except Exception as exc:                     # one broken scanner must not kill the scan
            results.append({"tool_name": name, "status": "Failed",
                            "error_message": f"Unexpected error: {exc.__class__.__name__}: {exc}"})
    return findings, results


def overall_status(results):
    ok = sum(r["status"] == "Success" for r in results)
    failed = sum(r["status"] == "Failed" for r in results)
    if ok == 0:
        return "Failed"
    return "Partial" if failed else "Completed"