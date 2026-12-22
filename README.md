# CodeSentinel – Automated Code Security Auditing Platform

CodeSentinel is a Python-based automated code security auditing platform designed to identify potential security vulnerabilities in software projects through automated scanning and risk analysis. It provides a centralized interface for reviewing security findings, assessing risk levels, and generating structured security reports.

The platform integrates multiple security scanning components with a Flask-based web interface to simplify the process of identifying and analyzing potential security issues in codebases.

## Key Features

- **Automated Security Scanning:** Performs automated security checks on submitted software projects.
- **Secret Detection:** Identifies potentially exposed secrets and sensitive information in source code.
- **Dependency Analysis:** Scans project dependencies to identify potential security risks.
- **Risk Assessment:** Evaluates security findings and assigns severity levels to prioritize remediation.
- **Centralized Dashboard:** Provides an interface to review scan results and security findings.
- **Detailed Findings:** Displays individual security findings with descriptions, severity levels, and remediation recommendations.
- **Multiple Report Formats:** Generates security reports in HTML, JSON, and SARIF formats.
- **SARIF Compatibility:** Supports Static Analysis Results Interchange Format (SARIF) for structured security findings.
- **Test Samples:** Includes clean and vulnerable sample applications for testing scanner functionality.

## Technology Stack

| Category | Technologies |
|---|---|
| Programming Language | Python |
| Backend Framework | Flask |
| Frontend | HTML, CSS, JavaScript |
| Database | SQLite |
| Data Management | SQLAlchemy |
| Security Analysis | Custom Python Scanners |
| Reporting | HTML, JSON, SARIF |
| Testing | Python, Pytest |
| Development Environment | Visual Studio Code |

## Project Architecture

CodeSentinel follows a modular architecture that separates the web application, scanning components, analysis logic, data models, and reporting functionality.

```text
CodeSentinel/
│
├── analysis/          # Security analysis and risk scoring
├── models/            # Database models
├── reports/           # HTML, JSON and SARIF report generators
├── scanners/          # Security scanning modules
├── static/
│   ├── css/           # Stylesheets
│   └── js/            # Frontend JavaScript
├── templates/         # Flask HTML templates
├── test_samples/      # Clean and vulnerable test projects
├── tests/             # Scanner test cases
│

Installation and Setup

1. Clone the Repository

git clone https://github.com/poojitharouthu/CodeSentinel.git

2. Navigate to the Project Directory

cd CodeSentinel

3. Create a Virtual Environment

python -m venv venv

4. Activate the Virtual Environment

Windows:

venv\Scripts\activate

Linux / macOS:

source venv/bin/activate

5. Install Dependencies

pip install -r requirements.txt

6. Run the Application

python app.py

Open the local URL displayed in the terminal to access the application.

Reporting Capabilities

CodeSentinel supports multiple report formats to make security findings easier to review and integrate into development workflows.

HTML Reports: Human-readable reports for reviewing scan results.

JSON Reports: Structured security findings for programmatic processing.

SARIF Reports: Standardized security analysis results for compatible development tools.

Testing

The project includes test cases and sample applications to validate scanner functionality.

Run the test suite using:

pytest

Security Considerations

Use CodeSentinel as an auditing aid, not as a replacement for a comprehensive security assessment.

Review findings manually before making security decisions.

Avoid uploading production credentials, API keys, or confidential source code to untrusted environments.

Configure application secrets through environment variables before production deployment.

Future Enhancements

Integration with additional static application security testing (SAST) tools.

Expanded vulnerability detection capabilities.

Improved remediation guidance and vulnerability prioritization.

Integration with CI/CD pipelines.

Enhanced security analytics and reporting.

Author
Poojitha Routhu
Computer Science Engineering Student
GitHub: @poojitharouthu
