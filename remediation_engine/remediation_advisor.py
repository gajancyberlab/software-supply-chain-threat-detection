
import json
from pathlib import Path
from collections import defaultdict
from packaging.version import Version, InvalidVersion


# ==================================================
# PROJECT PATHS
# ==================================================

PROJECT_ROOT = Path(__file__).resolve().parent.parent

VULNERABILITY_FILE = PROJECT_ROOT / "reports" / "vulnerability_report.json"
SBOM_FILE = PROJECT_ROOT / "reports" / "sbom.json"
OUTPUT_FILE = PROJECT_ROOT / "reports" / "remediation_report.json"


# ==================================================
# JSON HELPERS
# ==================================================

def load_json(file_path):
    with file_path.open("r", encoding="utf-8") as file:
        return json.load(file)


def save_json(file_path, data):
    with file_path.open("w", encoding="utf-8") as file:
        json.dump(data, file, indent=4)


# ==================================================
# VERSION HELPERS
# ==================================================

def parse_version(version):
    try:
        return Version(str(version).strip())
    except (InvalidVersion, TypeError, ValueError):
        return None


def get_fixed_versions(finding):
    valid_versions = []

    for value in finding.get("fixed_versions", []):
        parsed = parse_version(value)

        if parsed is not None:
            valid_versions.append({
                "version": str(value),
                "parsed": parsed
            })

    return valid_versions


def get_branch(version):
    parsed = parse_version(version)

    if parsed is None:
        return "UNKNOWN"

    return f"{parsed.major}.{parsed.minor}"


# ==================================================
# CANDIDATE EVALUATION
# ==================================================

def evaluate_candidate(candidate_text, candidate_version, findings):

    resolved = []
    unresolved = []

    for finding in findings:

        fixed_versions = get_fixed_versions(finding)

        if not fixed_versions:
            unresolved.append(finding.get("vulnerability_id"))
            continue

        is_resolved = False

        for fixed_item in fixed_versions:

            fixed_version = fixed_item["parsed"]

            same_major = (
                candidate_version.major == fixed_version.major
            )

            same_minor = (
                candidate_version.minor == fixed_version.minor
            )

            if (
                same_major
                and same_minor
                and candidate_version >= fixed_version
            ):
                is_resolved = True
                break

        if is_resolved:
            resolved.append(finding.get("vulnerability_id"))
        else:
            unresolved.append(finding.get("vulnerability_id"))

    return {
        "candidate_version": candidate_text,
        "release_branch": get_branch(candidate_text),
        "resolved_count": len(resolved),
        "unresolved_count": len(unresolved),
        "resolved_vulnerabilities": resolved,
        "unresolved_vulnerabilities": unresolved
    }


# ==================================================
# PACKAGE REMEDIATION ANALYSIS
# ==================================================

def analyse_package(package, findings, sbom_versions):

    current_version = sbom_versions.get(package)

    if not current_version:
        current_version = findings[0].get("installed_version")

    candidate_versions = {}

    no_fix_findings = []

    # Collect available fixed versions.
    for finding in findings:

        fixed_versions = get_fixed_versions(finding)

        if not fixed_versions:
            no_fix_findings.append(
                finding.get("vulnerability_id")
            )

        for item in fixed_versions:

            candidate_versions[item["version"]] = item["parsed"]

    recommendations = []

    # Evaluate every candidate.
    for candidate_text, candidate_version in candidate_versions.items():

        result = evaluate_candidate(
            candidate_text,
            candidate_version,
            findings
        )

        result["same_branch_as_declared"] = (
            get_branch(candidate_text) == get_branch(current_version)
        )

        recommendations.append(result)

    # Sort all candidates by effectiveness.
    recommendations.sort(
        key=lambda item: (
            -item["resolved_count"],
            item["unresolved_count"],
            parse_version(item["candidate_version"])
        )
    )

    # Group candidates by major.minor release branch.
    branch_groups = defaultdict(list)

    for recommendation in recommendations:

        branch = recommendation["release_branch"]
        branch_groups[branch].append(recommendation)

    branch_recommendations = []

    # Select the best candidate from each branch.
    for branch, candidates in sorted(branch_groups.items()):

        best_candidate = candidates[0]

        branch_recommendations.append({
            "release_branch": branch,
            "best_candidate": best_candidate,
            "candidate_count": len(candidates)
        })

    # Prefer the most effective candidate overall.
    best_overall = (
        recommendations[0] if recommendations else None
    )

    return {
        "package": package,
        "declared_version": current_version,
        "total_vulnerabilities": len(findings),
        "findings_without_fixed_version": len(no_fix_findings),
        "findings_without_fixed_version_ids": no_fix_findings,
        "best_candidate_overall": best_overall,
        "branch_recommendations": branch_recommendations,
        "all_candidate_recommendations": recommendations
    }


# ==================================================
# MAIN REMEDIATION ENGINE
# ==================================================

def generate_remediation_report():

    vulnerability_data = load_json(VULNERABILITY_FILE)
    sbom_data = load_json(SBOM_FILE)

    # Read package versions from SBOM.
    sbom_versions = {
        component["name"].strip().lower():
        component["version"].strip()
        for component in sbom_data.get("components", [])
    }

    # Group affected vulnerabilities.
    package_findings = defaultdict(list)

    for finding in vulnerability_data.get("results", []):

        if finding.get("affected_status") != "AFFECTED":
            continue

        package = finding.get("package", "").strip().lower()

        if package:
            package_findings[package].append(finding)

    package_reports = []

    for package, findings in sorted(package_findings.items()):

        result = analyse_package(
            package,
            findings,
            sbom_versions
        )

        package_reports.append(result)

    total_findings = sum(
        item["total_vulnerabilities"]
        for item in package_reports
    )

    report = {
        "project": "Software Supply Chain Threat Detection",
        "module": "Multi-Path Remediation Intelligence",
        "total_packages_analysed": len(package_reports),
        "total_vulnerability_findings": total_findings,
        "packages": package_reports
    }

    save_json(OUTPUT_FILE, report)

    # ==================================================
    # CONSOLE SUMMARY
    # ==================================================

    print("\n===== MULTI-PATH REMEDIATION INTELLIGENCE =====")

    print("Packages analysed:", len(package_reports))
    print("Vulnerability findings:", total_findings)

    for package in package_reports:

        print("\nPACKAGE:", package["package"])
        print("Declared version:", package["declared_version"])

        print("\nRELEASE BRANCH OPTIONS:")

        if not package["branch_recommendations"]:
            print("No usable candidate versions found.")

        for branch in package["branch_recommendations"]:

            best = branch["best_candidate"]

            print("\nBranch:", branch["release_branch"])
            print("Best candidate:", best["candidate_version"])
            print("Resolved:", best["resolved_count"])
            print("Unresolved:", best["unresolved_count"])
            print("Candidates evaluated:", branch["candidate_count"])

    print("\nReport saved to:", OUTPUT_FILE)


# ==================================================
# EXECUTION
# ==================================================

if __name__ == "__main__":
    generate_remediation_report()
