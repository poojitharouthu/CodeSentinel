import json
import os
import re
import sys

from .common import ToolFailure, ToolSkipped, make_finding, run_tool

PINNED = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*==\s*([A-Za-z0-9][A-Za-z0-9.!+_-]*)")
NAME_ONLY = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)")


def _canon(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def _parse(root, rel):
    pinned, unpinned = [], []
    with open(os.path.join(root, rel), "r", encoding="utf-8", errors="replace") as fh:
        for no, raw in enumerate(fh, 1):
            line = raw.split(" #")[0].split(";")[0].strip()
            if not line or line.startswith(("#", "-")):
                continue
            m = PINNED.match(line)
            if m:
                pinned.append((m.group(1), m.group(2), no))
            else:
                n = NAME_ONLY.match(line)
                if n:
                    unpinned.append((n.group(1), no))
    return pinned, unpinned


def scan(root, py_files, req_files, workdir):
    if not req_files:
        raise ToolSkipped("No requirements file found, so dependencies were not audited.")

    findings, locations, pinned_lines = [], {}, set()
    for rel in req_files:
        pinned, unpinned = _parse(root, rel)
        for name, ver, no in pinned:
            locations[_canon(name)] = (rel, no)
            pinned_lines.add(f"{name}=={ver}")
        for name, no in unpinned:
            findings.append(make_finding(
                title=f"Unpinned dependency: {name}", severity="INFO", confidence="HIGH", file=rel, line=no,
                description="This package has no exact version (==), so it cannot be audited reliably.",
                recommendation=f"Pin an exact version, e.g. {name}==<version>.",
                cwe="CWE-1104", scanner="pip-audit", category=f"unpinned-{_canon(name)}"))

    if not pinned_lines:
        raise ToolSkipped("No pinned (==) dependencies to audit.", findings)

    tmp_req = os.path.join(workdir, "pinned_requirements.txt")
    with open(tmp_req, "w", encoding="utf-8") as fh:
        fh.write("\n".join(sorted(pinned_lines)) + "\n")

    proc = run_tool([sys.executable, "-m", "pip_audit", "-r", tmp_req, "--no-deps", "--disable-pip",
                     "-f", "json", "--progress-spinner", "off"], cwd=workdir)
    try:
        data = json.loads(proc.stdout)
    except ValueError:
        raise ToolFailure("Could not obtain advisory data (network issue?): "
                          + (proc.stderr or "no output").strip()[-300:])

    for dep in data.get("dependencies", []):
        name, version = dep.get("name", ""), dep.get("version", "")
        rel, line = locations.get(_canon(name), (req_files[0], 0))
        for vuln in dep.get("vulns", []):
            vid = vuln.get("id", "UNKNOWN")
            fixes = vuln.get("fix_versions") or []
            fix_txt = f"Upgrade {name} to {' or '.join(fixes)}." if fixes else f"No fixed version is listed; check advisory {vid} and consider an alternative."
            aliases = ", ".join(vuln.get("aliases", [])[:3])
            findings.append(make_finding(
                title=f"Vulnerable dependency: {name} {version} ({vid})", severity="HIGH", confidence="MEDIUM",
                file=rel, line=line, scanner="pip-audit", category=f"vuln-{vid}", cwe="CWE-1395",
                description=(f"{name} {version} has a known vulnerability ({vid}{', ' + aliases if aliases else ''}). "
                             "pip-audit gives no CVSS score, so severity defaults to HIGH. "
                             + (vuln.get("description") or "")[:300]).strip(),
                impact="Attackers may exploit the known flaw in this third-party component.",
                recommendation=fix_txt))
    return findings