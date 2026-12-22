RULE_INFO = {
    "eval": {
        "title": "Use of eval()", "cwe": "CWE-95",
        "impact": "If untrusted input reaches eval(), an attacker can run arbitrary Python code on the server.",
        "recommendation": "Avoid eval(). Use ast.literal_eval() for literals or a dedicated parser, and explicitly validate permitted operations.",
    },
    "exec": {
        "title": "Use of exec()", "cwe": "CWE-94",
        "impact": "Dynamically executed code can give an attacker full control of the application process.",
        "recommendation": "Remove exec(). Replace dynamic code with explicit functions, dispatch tables or configuration.",
    },
    "pickle": {
        "title": "Unsafe deserialization", "cwe": "CWE-502",
        "impact": "Deserializing untrusted pickle or marshal data can execute attacker-controlled code.",
        "recommendation": "Use a safe format such as JSON. Only unpickle data you created and can authenticate (for example with an HMAC).",
    },
    "yaml-load": {
        "title": "yaml.load() without a safe loader", "cwe": "CWE-502",
        "impact": "Unsafe YAML loaders can construct arbitrary Python objects from untrusted documents.",
        "recommendation": "Use yaml.safe_load() or pass Loader=yaml.SafeLoader.",
    },
    "ssl-verify": {
        "title": "TLS certificate verification disabled", "cwe": "CWE-295",
        "impact": "Connections can be intercepted or tampered with by a man-in-the-middle attacker.",
        "recommendation": "Remove verify=False. Trust a proper CA bundle (verify='/path/to/ca.pem') if you use a private CA.",
    },
    "shell": {
        "title": "OS command execution risk", "cwe": "CWE-78",
        "impact": "If user-controlled data reaches a shell command, an attacker can run arbitrary system commands.",
        "recommendation": "Pass arguments as a list with shell=False, validate inputs against an allow-list, and use shlex.quote() if a shell is unavoidable.",
    },
    "weak-hash": {
        "title": "Weak hashing algorithm (MD5/SHA-1)", "cwe": "CWE-327",
        "impact": "Weak hashes are vulnerable to collisions and fast brute-force attacks, which is dangerous for passwords and integrity checks.",
        "recommendation": "Use SHA-256 or stronger for integrity. For passwords use bcrypt, scrypt or Argon2.",
    },
    "debug-mode": {
        "title": "Debug mode enabled", "cwe": "CWE-489",
        "impact": "The Flask/Werkzeug debugger can expose source code and allow remote code execution if reachable.",
        "recommendation": "Never run with debug=True in production. Drive it from an environment variable that defaults to off.",
    },
    "sql-injection": {
        "title": "Possible SQL injection", "cwe": "CWE-89",
        "impact": "Building SQL from strings lets attackers alter queries, read or modify data.",
        "recommendation": "Use parameterized queries, e.g. cursor.execute('SELECT * FROM t WHERE id = ?', (user_id,)).",
    },
    "secret": {
        "title": "Potential hardcoded credential", "cwe": "CWE-798",
        "impact": "Anyone with access to the source or its history can reuse the credential.",
        "recommendation": "Move secrets to environment variables or a secrets manager, rotate the exposed value and purge it from version history.",
    },
    "tempfile": {
        "title": "Insecure temporary file creation", "cwe": "CWE-377",
        "impact": "mktemp() is vulnerable to race conditions where an attacker pre-creates the file.",
        "recommendation": "Use tempfile.mkstemp() or tempfile.NamedTemporaryFile().",
    },
    "template-autoescape": {
        "title": "Template autoescaping disabled", "cwe": "CWE-79",
        "impact": "Unescaped output can lead to cross-site scripting (XSS).",
        "recommendation": "Enable autoescape=True or use select_autoescape().",
    },
}

GENERIC_IMPACT = "Depending on how the code is used, this could weaken the application's security."
GENERIC_RECOMMENDATION = (
    "Review the flagged code, confirm whether untrusted data can reach it, and apply the safer "
    "alternative described in the scanner guidance."
)


def enrich(finding):
    info = RULE_INFO.get(finding.get("category", ""))
    if info:
        finding["cwe"] = info["cwe"] or finding.get("cwe", "")
        finding["impact"] = finding.get("impact") or info["impact"]
        finding["recommendation"] = finding.get("recommendation") or info["recommendation"]
    finding["impact"] = finding.get("impact") or GENERIC_IMPACT
    finding["recommendation"] = finding.get("recommendation") or GENERIC_RECOMMENDATION
    return finding