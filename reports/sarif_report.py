import json

LEVELS = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note", "INFO": "note"}


def build_sarif_report(scan, findings):
    rules, results = {}, []
    for f in findings:
        rule_id = f.category or "CS-GENERIC"
        rules.setdefault(rule_id, {
            "id": rule_id, "name": rule_id,
            "shortDescription": {"text": f.title},
            "help": {"text": f.recommendation or ""},
            "properties": {"tags": [f.cwe_id] if f.cwe_id else []},
        })
        results.append({
            "ruleId": rule_id,
            "level": LEVELS.get(f.severity, "warning"),
            "message": {"text": f"{f.title}. {f.description or ''}"},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": f.file_path},
                "region": {"startLine": max(f.line_number or 1, 1)}}}],
            "properties": {"confidence": f.confidence, "scanners": f.scanner, "cwe": f.cwe_id},
        })
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "CodeSentinel", "version": "1.0.0", "rules": list(rules.values())}},
            "results": results,
        }],
    }, indent=2)