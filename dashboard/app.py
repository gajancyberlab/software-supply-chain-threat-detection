
import json
from pathlib import Path
from flask import Flask, render_template, send_file

app = Flask(__name__)

PROJECT_ROOT = Path(__file__).resolve().parent.parent

REPORT_FILE = PROJECT_ROOT / "reports" / "risk_assessment.json"
SBOM_FILE = PROJECT_ROOT / "reports" / "sbom.json"
CORRELATION_FILE = PROJECT_ROOT / "reports" / "sbom_vulnerability_report.json"
PRIORITY_FILE = PROJECT_ROOT / "reports" / "remediation_priority_report.json"

# New dependency compatibility report
COMPATIBILITY_FILE = (
    PROJECT_ROOT / "reports" / "dependency_compatibility_report.json"
)


def load_json(file_path):
    if not file_path.exists():
        return None

    try:
        with file_path.open("r", encoding="utf-8") as file:
            return json.load(file)
    except (json.JSONDecodeError, OSError) as error:
        print(f"Could not load {file_path.name}: {error}")
        return None


@app.route("/")
def dashboard():
    report = load_json(REPORT_FILE)

    if report is None:
        return "Risk assessment report not found or invalid. Run the risk scorer first."

    correlation = load_json(CORRELATION_FILE)
    priority_report = load_json(PRIORITY_FILE)

    # New compatibility data
    compatibility_report = load_json(COMPATIBILITY_FILE)

    remediation = report.get("remediation_recommendations", [])

    return render_template(
        "index_html.html",
        report=report,
        correlation=correlation,
        remediation=remediation,
        priority_report=priority_report,
        compatibility_report=compatibility_report
    )


@app.route("/download-sbom")
def download_sbom():
    if not SBOM_FILE.exists():
        return "SBOM file not found. Generate the SBOM first.", 404

    return send_file(
        SBOM_FILE,
        as_attachment=True,
        download_name="software_supply_chain_sbom.json",
        mimetype="application/json"
    )


@app.route("/download-priority-report")
def download_priority_report():
    if not PRIORITY_FILE.exists():
        return "Remediation priority report not found. Run the prioritizer first.", 404

    return send_file(
        PRIORITY_FILE,
        as_attachment=True,
        download_name="remediation_priority_report.json",
        mimetype="application/json"
    )


# New compatibility report download route
@app.route("/download-compatibility-report")
def download_compatibility_report():
    if not COMPATIBILITY_FILE.exists():
        return (
            "Dependency compatibility report not found. "
            "Run the compatibility engine first.",
            404
        )

    return send_file(
        COMPATIBILITY_FILE,
        as_attachment=True,
        download_name="dependency_compatibility_report.json",
        mimetype="application/json"
    )


if __name__ == "__main__":
    app.run(debug=True)
