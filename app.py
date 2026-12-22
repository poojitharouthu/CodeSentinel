import os
import tempfile
from collections import Counter

from flask import Flask, Response, abort, flash, redirect, render_template, request, url_for
from werkzeug.utils import secure_filename

from analysis.normalizer import normalize
from analysis.project_loader import UploadError, collect_files, prepare_project
from analysis.risk_score import calculate_score, grade
from analysis.severity import SEVERITIES, rank
from config import Config
from models.database import Finding, Scan, ScanTool, db
from reports.html_report import build_html_report
from reports.json_report import build_json_report
from reports.sarif_report import build_sarif_report
from scanners.scanner_manager import overall_status, run_all

app = Flask(__name__)
app.config.from_object(Config)
os.makedirs(app.instance_path, exist_ok=True)
app.config["SQLALCHEMY_DATABASE_URI"] = (
    "sqlite:///" + os.path.join(app.instance_path, "codesentinel.db").replace("\\", "/"))
db.init_app(app)


def sorted_findings(scan):
    return sorted(scan.findings, key=lambda f: (-rank(f.severity), f.file_path or "", f.line_number or 0))


@app.errorhandler(413)
def too_large(_):
    flash("Upload too large. The limit is 10 MB.", "danger")
    return redirect(url_for("index"))


@app.route("/")
def index():
    scans = Scan.query.order_by(Scan.scan_date.desc()).limit(20).all()
    return render_template("index.html", scans=scans)


@app.post("/scan")
def start_scan():
    upload = request.files.get("project")
    if not upload or not upload.filename:
        flash("Please choose a .py or .zip file.", "warning")
        return redirect(url_for("index"))

    name = (request.form.get("project_name", "").strip()[:100]
            or os.path.splitext(secure_filename(upload.filename))[0] or "Untitled project")
    try:
        with tempfile.TemporaryDirectory(prefix="codesentinel_") as workdir:   # cleaned up automatically
            root = prepare_project(upload, workdir)
            py_files, req_files = collect_files(root)
            if not py_files and not req_files:
                raise UploadError("No Python files or requirements files were found in the upload.")
            raw, tools = run_all(root, py_files, req_files, workdir)
    except UploadError as exc:
        flash(str(exc), "danger")
        return redirect(url_for("index"))

    findings = normalize(raw)
    scan = Scan(project_name=name, scan_status=overall_status(tools),
                total_findings=len(findings), security_score=calculate_score(findings))
    db.session.add(scan)
    db.session.flush()
    for f in findings:
        db.session.add(Finding(
            scan_id=scan.id, title=f["title"][:255], severity=f["severity"], confidence=f["confidence"],
            file_path=f["file"], line_number=f["line"], description=f["description"], impact=f["impact"],
            recommendation=f["recommendation"], cwe_id=f["cwe"], scanner=f["scanner"],
            category=f.get("category", ""), snippet=f.get("snippet", "")))
    for t in tools:
        db.session.add(ScanTool(scan_id=scan.id, **t))
    db.session.commit()
    return redirect(url_for("dashboard", scan_id=scan.id))


SCANNER_NAMES = ["Bandit", "Custom AST Scanner", "Custom Secret Scanner", "detect-secrets", "pip-audit"]
GROUPS = ("All", "Code", "Secrets", "Dependencies")


def finding_group(f):
    cat = f.category or ""
    if cat == "secret":
        return "Secrets"
    if cat.startswith(("vuln-", "unpinned-")):
        return "Dependencies"
    return "Code"


@app.route("/scan/<int:scan_id>")
def dashboard(scan_id):
    scan = db.get_or_404(Scan, scan_id)
    findings = sorted_findings(scan)

    sev_counts = {s: 0 for s in SEVERITIES}
    group_sev = {g: {s: 0 for s in SEVERITIES} for g in GROUPS}
    for f in findings:
        if f.severity in sev_counts:
            sev_counts[f.severity] += 1
            group_sev["All"][f.severity] += 1
            group_sev[finding_group(f)][f.severity] += 1

    scanner_counts = {n: sum(1 for f in findings if n in (f.scanner or "")) for n in SCANNER_NAMES}
    conf_counts = {c: sum(1 for f in findings if f.confidence == c) for c in ("HIGH", "MEDIUM", "LOW")}
    cats = Counter((f.cwe_id or "Unclassified") for f in findings).most_common(6)
    top_files = Counter(f.file_path for f in findings).most_common(5)

    previous = (Scan.query.filter(Scan.project_name == scan.project_name, Scan.id < scan.id)
                .order_by(Scan.id.desc()).first())
    delta_findings = scan.total_findings - previous.total_findings if previous else None
    delta_score = scan.security_score - previous.security_score if previous else None

    recent = Scan.query.order_by(Scan.scan_date.desc()).limit(5).all()
    return render_template(
        "dashboard.html", scan=scan, sev_counts=sev_counts, sev_list=[sev_counts[s] for s in SEVERITIES],
        group_sev=group_sev, scanner_counts=scanner_counts, conf_counts=conf_counts, cats=cats,
        top_files=top_files, files_affected=len({f.file_path for f in findings}),
        crit_high=sev_counts["CRITICAL"] + sev_counts["HIGH"],
        tools_ok=sum(1 for t in scan.tools if t.status == "Success"), tools_total=len(scan.tools),
        delta_findings=delta_findings, delta_score=delta_score, recent=recent,
        grade=grade(scan.security_score))


@app.route("/scan/<int:scan_id>/findings")
def findings_explorer(scan_id):
    scan = db.get_or_404(Scan, scan_id)
    sev = request.args.get("severity", "").upper()
    scanner = request.args.get("scanner", "")
    q = request.args.get("q", "").strip().lower()
    items = sorted_findings(scan)
    if sev:
        items = [f for f in items if f.severity == sev]
    if scanner:
        items = [f for f in items if scanner in (f.scanner or "")]
    if q:
        items = [f for f in items
                 if q in f"{f.title} {f.file_path} {f.description} {f.cwe_id}".lower()]
    return render_template("findings.html", scan=scan, findings=items, severities=SEVERITIES,
                           scanners=["Bandit", "Custom AST Scanner", "Custom Secret Scanner",
                                     "detect-secrets", "pip-audit"],
                           sel_sev=sev, sel_scanner=scanner, q=request.args.get("q", ""))


@app.route("/finding/<int:finding_id>")
def finding_detail(finding_id):
    finding = db.get_or_404(Finding, finding_id)
    return render_template("finding_detail.html", f=finding, scan=finding.scan)


@app.route("/scan/<int:scan_id>/report/<fmt>")
def download_report(scan_id, fmt):
    scan = db.get_or_404(Scan, scan_id)
    findings = sorted_findings(scan)
    if fmt == "html":
        body, mime = build_html_report(scan, findings, scan.tools), "text/html"
    elif fmt == "json":
        body, mime = build_json_report(scan, findings, scan.tools), "application/json"
    elif fmt == "sarif":
        body, mime = build_sarif_report(scan, findings), "application/sarif+json"
    else:
        abort(404)
    ext = "sarif" if fmt == "sarif" else fmt
    return Response(body, mimetype=mime,
                    headers={"Content-Disposition": f'attachment; filename="codesentinel_scan{scan_id}.{ext}"'})


@app.post("/scan/<int:scan_id>/delete")
def delete_scan(scan_id):
    scan = db.get_or_404(Scan, scan_id)
    db.session.delete(scan)
    db.session.commit()
    flash("Scan deleted.", "info")
    return redirect(url_for("index"))


with app.app_context():
    db.create_all()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)