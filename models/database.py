from datetime import datetime, timezone

from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()


def _now():
    return datetime.now(timezone.utc)


class Scan(db.Model):
    __tablename__ = "scans"
    id = db.Column(db.Integer, primary_key=True)
    project_name = db.Column(db.String(120), nullable=False)
    scan_date = db.Column(db.DateTime, default=_now)
    scan_status = db.Column(db.String(20), default="Completed")   # Completed / Partial / Failed
    total_findings = db.Column(db.Integer, default=0)
    security_score = db.Column(db.Integer, default=100)
    findings = db.relationship("Finding", backref="scan", cascade="all, delete-orphan")
    tools = db.relationship("ScanTool", backref="scan", cascade="all, delete-orphan")

    def to_dict(self):
        return {
            "scan_id": self.id,
            "project_name": self.project_name,
            "scan_date": self.scan_date.isoformat() if self.scan_date else None,
            "scan_status": self.scan_status,
            "total_findings": self.total_findings,
            "security_score": self.security_score,
        }


class Finding(db.Model):
    __tablename__ = "findings"
    id = db.Column(db.Integer, primary_key=True)
    scan_id = db.Column(db.Integer, db.ForeignKey("scans.id"), nullable=False)
    title = db.Column(db.String(255), nullable=False)
    severity = db.Column(db.String(12), nullable=False)
    confidence = db.Column(db.String(12), default="MEDIUM")
    file_path = db.Column(db.String(500))
    line_number = db.Column(db.Integer, default=0)
    description = db.Column(db.Text)
    impact = db.Column(db.Text)
    recommendation = db.Column(db.Text)
    cwe_id = db.Column(db.String(20))
    scanner = db.Column(db.String(200))
    category = db.Column(db.String(120))
    snippet = db.Column(db.Text)

    def to_dict(self):
        return {
            "title": self.title, "severity": self.severity, "confidence": self.confidence,
            "file": self.file_path, "line": self.line_number, "description": self.description,
            "impact": self.impact, "recommendation": self.recommendation, "cwe": self.cwe_id,
            "scanners": [s.strip() for s in (self.scanner or "").split(",") if s.strip()],
            "rule": self.category, "snippet": self.snippet,
        }


class ScanTool(db.Model):
    __tablename__ = "scan_tools"
    id = db.Column(db.Integer, primary_key=True)
    scan_id = db.Column(db.Integer, db.ForeignKey("scans.id"), nullable=False)
    tool_name = db.Column(db.String(60))
    status = db.Column(db.String(20))          # Success / Failed / Skipped
    error_message = db.Column(db.Text)

    def to_dict(self):
        return {"tool": self.tool_name, "status": self.status, "message": self.error_message}