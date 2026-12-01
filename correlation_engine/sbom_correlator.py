
import json
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent

SBOM_FILE = PROJECT_ROOT / "reports" / "sbom.json"
VULNERABILITY_FILE = PROJECT_ROOT / "reports" / "vulnerability_report.json"
OUTPUT_FILE = PROJECT_ROOT / "reports" / "sbom_vulnerability_report.json"


def load_json(file_path):
    with file_path.open("r", encoding="utf-8") as file:
        return json.load(file)


def correlate():
    sbom = load_json(SBOM_FILE)
    vulnerability_data = load_json(VULNERABILITY_FILE)

    sbom_packages = {
        (
            component["name"].strip().lower(),
            component["version"].strip()
        )
        for component in sbom.get("components", [])
    }

    matched_findings = []
    unmatched_findings = []

    for finding in vulnerability_data.get("results", []):
        package = finding.get("package", "").strip().lower()
        version = finding.get("installed_version", "").strip()

        if (package, version) in sbom_packages:
            matched_findings.append(finding)
        else:
            unmatched_findings.append(finding)

    affected_packages = sorted({
        finding["package"].strip().lower()
        for finding in matched_findings
    })

    report = {
        "project": "Software Supply Chain Threat Detection",
        "sbom_packages": len(sbom_packages),
        "total_vulnerability_findings": len(vulnerability_data.get("results", [])),
        "matched_findings": len(matched_findings),
        "unmatched_findings": len(unmatched_findings),
        "affected_packages": affected_packages,
        "correlated_vulnerabilities": matched_findings,
        "unmatched_vulnerabilities": unmatched_findings
    }

    with OUTPUT_FILE.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    print("\n===== SBOM VULNERABILITY CORRELATION =====")
    print("SBOM packages:", len(sbom_packages))
    print("Total findings:", report["total_vulnerability_findings"])
    print("Matched findings:", len(matched_findings))
    print("Unmatched findings:", len(unmatched_findings))
    print("Affected packages:", len(affected_packages))
    print("\nReport saved to:", OUTPUT_FILE)


if __name__ == "__main__":
    correlate()
