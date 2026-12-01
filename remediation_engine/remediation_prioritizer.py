
import json
from pathlib import Path
from collections import defaultdict
from datetime import datetime, timezone

BASE_DIR = Path(__file__).resolve().parent.parent

VULNERABILITY_REPORT = BASE_DIR / "reports" / "vulnerability_report.json"
OUTPUT_REPORT = BASE_DIR / "reports" / "remediation_priority_report.json"

SEVERITY_WEIGHTS = {
    "CRITICAL": 10,
    "HIGH": 7.5,
    "MEDIUM": 5,
    "LOW": 2.5,
    "UNKNOWN": 1
}


def load_report(path):
    if not path.exists():
        raise FileNotFoundError(f"Report not found: {path}")

    with path.open("r", encoding="utf-8") as file:
        return json.load(file)


def get_priority(score, critical_count, high_count):
    if critical_count > 0:
        return "CRITICAL"
    if score >= 7 or high_count >= 5:
        return "URGENT"
    if score >= 5:
        return "HIGH"
    if score >= 3:
        return "MEDIUM"
    return "LOW"


def analyse_package(package, findings):
    severity_counts = {
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
        "UNKNOWN": 0
    }

    cvss_scores = []
    weighted_total = 0
    reasons = []
    remediation_actions = []

    for finding in findings:
        severity = str(finding.get("severity", "UNKNOWN")).upper()

        if severity not in severity_counts:
            severity = "UNKNOWN"

        severity_counts[severity] += 1
        weighted_total += SEVERITY_WEIGHTS[severity]

        cvss = finding.get("cvss_score")

        if isinstance(cvss, (int, float)) and 0 <= cvss <= 10:
            cvss_scores.append(float(cvss))

        if severity == "CRITICAL":
            reasons.append(
                f"Contains critical vulnerability: "
                f"{finding.get('vulnerability_id', 'Unknown ID')}"
            )

        elif severity == "HIGH":
            reasons.append(
                f"Contains high-severity vulnerability: "
                f"{finding.get('vulnerability_id', 'Unknown ID')}"
            )

        if finding.get("affected_status") == "AFFECTED":
            remediation_actions.append({
                "vulnerability_id": finding.get("vulnerability_id"),
                "severity": severity,
                "fixed_versions": finding.get("fixed_versions", []),
                "action": (
                    "Review fixed versions and plan a tested dependency update."
                    if finding.get("fixed_versions")
                    else "Investigate manually; no fixed version is listed."
                )
            })

    total = len(findings)

    average_cvss = (
        round(sum(cvss_scores) / len(cvss_scores), 2)
        if cvss_scores else None
    )

    # Average weighted severity keeps the package score on a 0–10 scale.
    risk_score = round(weighted_total / total, 2) if total else 0

    priority = get_priority(
        risk_score,
        severity_counts["CRITICAL"],
        severity_counts["HIGH"]
    )

    if not reasons:
        reasons.append(
            "No critical or high-severity findings; review remaining findings."
        )

    return {
        "package": package,
        "total_vulnerabilities": total,
        "severity_counts": severity_counts,
        "average_cvss": average_cvss,
        "risk_score": risk_score,
        "risk_score_scale": "0-10",
        "priority": priority,
        "priority_reasons": sorted(set(reasons)),
        "remediation_actions": remediation_actions
    }


def generate_priority_report():
    report = load_report(VULNERABILITY_REPORT)
    findings = report.get("results", [])

    packages = defaultdict(list)

    for finding in findings:
        if finding.get("affected_status") != "AFFECTED":
            continue

        package = finding.get("package")

        if package:
            packages[package].append(finding)

    package_results = [
        analyse_package(package, package_findings)
        for package, package_findings in packages.items()
    ]

    priority_order = {
        "CRITICAL": 1,
        "URGENT": 2,
        "HIGH": 3,
        "MEDIUM": 4,
        "LOW": 5
    }

    package_results.sort(
        key=lambda item: (
            priority_order[item["priority"]],
            -item["risk_score"],
            -item["total_vulnerabilities"]
        )
    )

    for rank, package in enumerate(package_results, start=1):
        package["remediation_rank"] = rank

    priority_summary = {
        priority: sum(
            1 for item in package_results
            if item["priority"] == priority
        )
        for priority in priority_order
    }

    output = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "project": report.get("project", "Unknown"),
        "total_packages": len(package_results),
        "total_affected_vulnerabilities": sum(
            item["total_vulnerabilities"]
            for item in package_results
        ),
        "priority_summary": priority_summary,
        "ranking_method": (
            "Packages are ranked by priority category, then average "
            "weighted severity score, then vulnerability count."
        ),
        "score_method": (
            "Average severity weight: CRITICAL=10, HIGH=7.5, "
            "MEDIUM=5, LOW=2.5, UNKNOWN=1."
        ),
        "packages": package_results
    }

    OUTPUT_REPORT.parent.mkdir(parents=True, exist_ok=True)

    with OUTPUT_REPORT.open("w", encoding="utf-8") as file:
        json.dump(output, file, indent=4)

    print("\n===== RISK-BASED REMEDIATION PRIORITIZATION =====")
    print(f"Packages analysed: {len(package_results)}")
    print(
        "Affected vulnerabilities:",
        output["total_affected_vulnerabilities"]
    )

    print("\nPRIORITY SUMMARY:")
    for priority, count in priority_summary.items():
        print(f"{priority}: {count} packages")

    print("\nPACKAGE REMEDIATION RANKING:")

    for item in package_results:
        print(
            f"\n#{item['remediation_rank']} {item['package']}"
            f"\nPriority: {item['priority']}"
            f"\nRisk score: {item['risk_score']}/10"
            f"\nAverage CVSS: {item['average_cvss']}"
            f"\nFindings: {item['total_vulnerabilities']}"
            f"\nSeverity counts: {item['severity_counts']}"
        )

        for reason in item["priority_reasons"][:3]:
            print(f"Reason: {reason}")

    print(f"\nReport saved to: {OUTPUT_REPORT}")


if __name__ == "__main__":
    generate_priority_report()
