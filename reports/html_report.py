from flask import render_template

from analysis.risk_score import grade


def build_html_report(scan, findings, tools):
    return render_template("report.html", scan=scan, findings=findings, tools=tools,
                           grade=grade(scan.security_score))