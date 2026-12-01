import json
from pathlib import Path
from datetime import datetime, timezone

PROJECT_ROOT = Path(__file__).resolve().parent.parent

INPUT_FILE = PROJECT_ROOT / "reports" / "vulnerability_report.json"
OUTPUT_FILE = PROJECT_ROOT / "reports" / "risk_assessment.json"

# Custom project weights, not official CVSS scores
RISK_WEIGHTS = {
    "CRITICAL": 10,
    "HIGH": 7,
    "MEDIUM": 4,
    "LOW": 1,
    "UNKNOWN": 2
}

SEVERITY_ORDER = {
    "CRITICAL": 5,
    "HIGH": 4,
    "MEDIUM": 3,
    "LOW": 2,
    "UNKNOWN": 1
}


def get_severity(finding):
    severity = finding.get("severity", "UNKNOWN")

    if not isinstance(severity, str):
        return "UNKNOWN"

    severity = severity.upper()

    if severity not in RISK_WEIGHTS:
        return "UNKNOWN"

    return severity


def calculate_risk(findings):
    counts = {
        severity: 0 for severity in RISK_WEIGHTS
    }

    total_weight = 0

    for finding in findings:
        severity = get_severity(finding)
        counts[severity] += 1
        total_weight += RISK_WEIGHTS[severity]

    total = len(findings)

    # Normalized weighted average: 0 to 100
    if total > 0:
        risk_score = round(
            (total_weight / (total * 10)) * 100, 2
        )
    else:
        risk_score = 0

    if counts["CRITICAL"] > 0 or risk_score >= 70:
        risk_level = "CRITICAL"
    elif risk_score >= 40:
        risk_level = "HIGH"
    elif risk_score >= 20:
        risk_level = "MEDIUM"
    elif risk_score > 0:
        risk_level = "LOW"
    else:
        risk_level = "NO FINDINGS"

    return {
        "total_vulnerabilities": total,
        "severity_breakdown": counts,
        "risk_score": risk_score,
        "risk_level": risk_level
    }


def analyze_packages(findings):
    packages = {}

    for finding in findings:
        package = finding.get("package") or "Unknown package"
        severity = get_severity(finding)

        if package not in packages:
            packages[package] = {
                "package": package,
                "vulnerability_count": 0,
                "severity_breakdown": {
                    level: 0 for level in RISK_WEIGHTS
                },
                "weighted_score": 0,
                "max_severity": "UNKNOWN"
            }

        item = packages[package]
        item["vulnerability_count"] += 1
        item["severity_breakdown"][severity] += 1
        item["weighted_score"] += RISK_WEIGHTS[severity]

        if (
            SEVERITY_ORDER[severity]
            > SEVERITY_ORDER[item["max_severity"]]
        ):
            item["max_severity"] = severity

    results = []

    for item in packages.values():
        count = item["vulnerability_count"]

        item["risk_score"] = round(
            (item["weighted_score"] / (count * 10)) * 100,
            2
        )

        if item["max_severity"] == "CRITICAL":
            item["priority"] = "IMMEDIATE"
        elif item["max_severity"] == "HIGH":
            item["priority"] = "URGENT"
        elif item["max_severity"] == "MEDIUM":
            item["priority"] = "PLANNED"
        else:
            item["priority"] = "REVIEW"

        del item["weighted_score"]
        results.append(item)

    results.sort(
        key=lambda item: (
            SEVERITY_ORDER[item["max_severity"]],
            item["risk_score"],
            item["vulnerability_count"]
        ),
        reverse=True
    )

    return results


def build_remediation(findings):
    recommendations = []

    for finding in findings:
        severity = get_severity(finding)

        fixed_versions = finding.get("fixed_versions", [])

        if not isinstance(fixed_versions, list):
            fixed_versions = []

        if fixed_versions:
            action = (
                "Check compatibility and upgrade to a fixed version: "
                + ", ".join(str(v) for v in fixed_versions)
            )
        elif severity == "UNKNOWN":
            action = (
                "Verify severity and affected version manually."
            )
        else:
            action = (
                "Check the advisory for an available patch or workaround."
            )

        recommendations.append({
            "package": finding.get("package", "Unknown package"),
            "installed_version": finding.get(
                "installed_version", "Unknown"
            ),
            "vulnerability_id": finding.get(
                "vulnerability_id", "Unknown"
            ),
            "severity": severity,
            "recommendation": action
        })

    recommendations.sort(
        key=lambda item: SEVERITY_ORDER[item["severity"]],
        reverse=True
    )

    return recommendations


def main():
    if not INPUT_FILE.exists():
        print("Vulnerability report not found!")
        print("Run the OSV checker first.")
        return

    with INPUT_FILE.open("r", encoding="utf-8") as file:
        data = json.load(file)

    findings = data.get("results", [])

    if not isinstance(findings, list):
        print("Invalid vulnerability report format!")
        return

    assessment = calculate_risk(findings)
    package_analysis = analyze_packages(findings)
    remediation = build_remediation(findings)

    report = {
        "project": "Software Supply Chain Threat Detection",
        "assessment_time": datetime.now(
            timezone.utc
        ).isoformat(),
        "scoring_method": (
            "Custom normalized weighted severity average"
        ),
        "assessment": assessment,
        "package_analysis": package_analysis,
        "remediation_recommendations": remediation
    }

    OUTPUT_FILE.parent.mkdir(
        parents=True, exist_ok=True
    )

    with OUTPUT_FILE.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    print("\n===== RISK ASSESSMENT =====")
    print("Total vulnerabilities:", assessment["total_vulnerabilities"])

    print("\nSeverity breakdown:")
    for severity, count in assessment["severity_breakdown"].items():
        print(f"{severity}: {count}")

    print("\nRisk Score:", assessment["risk_score"], "/ 100")
    print("Risk Level:", assessment["risk_level"])

    print("\n===== TOP PACKAGE RISKS =====")

    for package in package_analysis[:10]:
        print(
            package["package"],
            "| Risk:", package["risk_score"],
            "| Priority:", package["priority"],
            "| Findings:", package["vulnerability_count"]
        )

    print("\n===== REMEDIATION =====")
    print("Recommendations generated:", len(remediation))

    print("\nReport saved:", OUTPUT_FILE)


if __name__ == "__main__":
    main()