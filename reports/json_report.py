import json


def build_json_report(scan, findings, tools):
    return json.dumps({
        "generator": {"name": "CodeSentinel", "version": "1.0.0"},
        "scan": scan.to_dict(),
        "scanners": [t.to_dict() for t in tools],
        "findings": [f.to_dict() for f in findings],
    }, indent=2)