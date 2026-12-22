import ast

from .common import make_finding, redact_line

SCANNER = "Custom AST Scanner"

SUBPROCESS_FUNCS = {
    "subprocess.call", "subprocess.run", "subprocess.Popen", "subprocess.check_call",
    "subprocess.check_output", "subprocess.getoutput", "subprocess.getstatusoutput",
}
UNSAFE_DESERIALIZERS = {
    "pickle.load", "pickle.loads", "cPickle.load", "cPickle.loads",
    "dill.load", "dill.loads", "marshal.load", "marshal.loads",
}
SUSPICIOUS_IMPORTS = {
    "telnetlib": ("Use of telnetlib (cleartext protocol)", "CWE-319",
                  "Telnet sends data, including credentials, without encryption.",
                  "Use SSH (for example paramiko) instead of Telnet."),
    "ftplib": ("Use of ftplib (cleartext protocol)", "CWE-319",
               "Plain FTP sends credentials and data without encryption.",
               "Use SFTP or FTPS (ftplib.FTP_TLS) instead."),
    "Crypto": ("Use of PyCrypto (unmaintained)", "CWE-327",
               "PyCrypto no longer receives security fixes.",
               "Migrate to the maintained 'cryptography' or 'pycryptodome' packages."),
}


def is_static(node):
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, (ast.List, ast.Tuple)):
        return all(is_static(e) for e in node.elts)
    if isinstance(node, ast.BinOp):
        return is_static(node.left) and is_static(node.right)
    return False


def is_dynamic_string(node):
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return not is_static(node)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return True
    return False


def is_const(node, value):
    return isinstance(node, ast.Constant) and node.value is value


class SecurityVisitor(ast.NodeVisitor):
    def __init__(self, rel, lines):
        self.rel, self.lines = rel, lines
        self.findings = []
        self.aliases = {}
        self.dynamic_sql_vars = set()

    def add(self, node, category, title, severity, confidence, description, **extra):
        line = getattr(node, "lineno", 0)
        snippet = redact_line(self.lines[line - 1].strip())[:200] if 0 < line <= len(self.lines) else ""
        self.findings.append(make_finding(
            title=title, severity=severity, confidence=confidence, file=self.rel, line=line,
            description=description, scanner=SCANNER, category=category, snippet=snippet, **extra))

    # ----- imports & aliases -----
    def visit_Import(self, node):
        for a in node.names:
            top = a.name.split(".")[0]
            self.aliases[a.asname or top] = a.name if a.asname else top
            self._check_import(node, top)
        self.generic_visit(node)

    def visit_ImportFrom(self, node):
        if node.module and node.level == 0:
            for a in node.names:
                self.aliases[a.asname or a.name] = f"{node.module}.{a.name}"
            self._check_import(node, node.module.split(".")[0])
        self.generic_visit(node)

    def _check_import(self, node, top):
        if top in SUSPICIOUS_IMPORTS:
            title, cwe, impact, rec = SUSPICIOUS_IMPORTS[top]
            self.add(node, f"import-{top}", title, "LOW", "HIGH",
                     f"The module '{top}' is imported.", cwe=cwe, impact=impact, recommendation=rec)

    def qualname(self, node):
        parts = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if isinstance(node, ast.Name):
            parts.append(self.aliases.get(node.id, node.id))
            return ".".join(reversed(parts))
        return None

    # ----- light taint tracking for SQL -----
    def visit_Assign(self, node):
        if is_dynamic_string(node.value):
            for t in node.targets:
                if isinstance(t, ast.Name):
                    self.dynamic_sql_vars.add(t.id)
        self.generic_visit(node)

    def visit_Call(self, node):
        name = self.qualname(node.func)
        if name:
            self.check_call(node, name)
        self.generic_visit(node)

    def check_call(self, node, name):
        kw = {k.arg: k.value for k in node.keywords if k.arg}
        arg0 = node.args[0] if node.args else None
        dynamic = arg0 is not None and not is_static(arg0)

        if name in ("eval", "exec"):
            if dynamic:
                self.add(node, name, f"Use of {name}() on dynamic input", "HIGH", "MEDIUM",
                         f"{name}() receives a non-constant argument, so untrusted data could be executed as code.")
            else:
                self.add(node, name, f"Use of {name}() with constant input", "LOW", "LOW",
                         f"{name}() is called with a constant. Not directly exploitable, but it is a risky pattern.")

        elif name in UNSAFE_DESERIALIZERS:
            self.add(node, "pickle", f"Unsafe deserialization via {name}()", "MEDIUM", "MEDIUM",
                     f"{name}() can execute code embedded in untrusted data. Risk depends on where the data comes from.")

        elif name == "yaml.load":
            loader = kw.get("Loader") or (node.args[1] if len(node.args) > 1 else None)
            lname = self.qualname(loader) if loader is not None else None
            if not lname or "Safe" not in lname.split(".")[-1]:
                self.add(node, "yaml-load", "yaml.load() without a safe loader", "HIGH", "MEDIUM",
                         "yaml.load() is called without SafeLoader.")

        elif name in SUBPROCESS_FUNCS and is_const(kw.get("shell"), True):
            if dynamic:
                self.add(node, "shell", f"{name}() with shell=True and dynamic command", "HIGH", "HIGH",
                         "A non-constant command is run through the shell, enabling command injection if it is user-influenced.")
            else:
                self.add(node, "shell", f"{name}() with shell=True", "LOW", "MEDIUM",
                         "The command is constant, but shell=True is still discouraged.")

        elif name in ("os.system", "os.popen"):
            if dynamic:
                self.add(node, "shell", f"{name}() with dynamic command", "HIGH", "HIGH",
                         f"{name}() runs a non-constant command through the shell.")
            else:
                self.add(node, "shell", f"{name}() with constant command", "LOW", "MEDIUM",
                         f"{name}() always uses a shell, even for constant commands.")

        elif name in ("hashlib.md5", "hashlib.sha1") or (
                name == "hashlib.new" and isinstance(arg0, ast.Constant)
                and str(arg0.value).lower() in ("md5", "sha1")):
            if not is_const(kw.get("usedforsecurity"), False):
                self.add(node, "weak-hash", "Weak hashing algorithm (MD5/SHA-1)", "MEDIUM", "MEDIUM",
                         "MD5/SHA-1 are cryptographically weak. Fine for checksums, unsafe for security uses.")

        elif name.endswith(".run") and is_const(kw.get("debug"), True):
            self.add(node, "debug-mode", "Application started with debug=True", "MEDIUM", "MEDIUM",
                     "Debug mode exposes an interactive debugger and detailed errors.")

        elif name == "tempfile.mktemp":
            self.add(node, "tempfile", "Use of tempfile.mktemp()", "LOW", "HIGH",
                     "mktemp() returns a name without creating the file, which is race-prone.")

        elif name.split(".")[-1] == "Environment" and is_const(kw.get("autoescape"), False):
            self.add(node, "template-autoescape", "Jinja2 autoescape disabled", "MEDIUM", "HIGH",
                     "Autoescaping is explicitly turned off.")

        # cross-cutting checks
        if is_const(kw.get("verify"), False) or name == "ssl._create_unverified_context":
            self.add(node, "ssl-verify", "TLS certificate verification disabled", "MEDIUM", "HIGH",
                     "Certificate verification is disabled for this connection.")

        if name.split(".")[-1] in ("execute", "executemany") and arg0 is not None:
            if is_dynamic_string(arg0):
                self.add(node, "sql-injection", "SQL query built with string formatting", "HIGH", "MEDIUM",
                         "The SQL statement is assembled from dynamic values instead of bound parameters.")
            elif isinstance(arg0, ast.Name) and arg0.id in self.dynamic_sql_vars:
                self.add(node, "sql-injection", "SQL query built with string formatting", "HIGH", "LOW",
                         f"The query variable '{arg0.id}' was built with string formatting earlier in this file.")


def scan_source(root, rel):
    import os
    with open(os.path.join(root, rel), "r", encoding="utf-8", errors="replace") as fh:
        source = fh.read()
    try:
        tree = ast.parse(source, filename=rel)          # parse only, never executes
    except Exception as exc:
        return [make_finding(
            title="Python file could not be parsed", severity="INFO", confidence="HIGH", file=rel,
            line=getattr(exc, "lineno", 0) or 0, scanner=SCANNER, category="parse-error",
            description=f"AST analysis was skipped for this file ({exc.__class__.__name__}).",
            recommendation="Fix the syntax error so the file can be analysed.")]
    visitor = SecurityVisitor(rel, source.splitlines())
    visitor.visit(tree)
    return visitor.findings


def scan(root, py_files, req_files, workdir):
    findings = []
    for rel in py_files:
        findings.extend(scan_source(root, rel))
    return findings