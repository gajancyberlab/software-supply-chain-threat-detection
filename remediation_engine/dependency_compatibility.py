
import json
from pathlib import Path
from collections import defaultdict
from datetime import datetime, timezone

from packaging.requirements import Requirement
from packaging.version import Version, InvalidVersion
from packaging.utils import canonicalize_name


# ==================================================
# PROJECT PATHS
# ==================================================

BASE_DIR = Path(__file__).resolve().parent.parent

REQUIREMENTS_FILE = BASE_DIR / "requirements.txt"
SBOM_FILE = BASE_DIR / "reports" / "sbom.json"
REMEDIATION_FILE = BASE_DIR / "reports" / "remediation_report.json"

OUTPUT_FILE = BASE_DIR / "reports" / "dependency_compatibility_report.json"


# ==================================================
# FILE HELPERS
# ==================================================

def load_json(path, required=True):
    if not path.exists():
        if required:
            raise FileNotFoundError(f"File not found: {path}")
        return {}

    with path.open("r", encoding="utf-8") as file:
        return json.load(file)


def save_json(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)

    with path.open("w", encoding="utf-8") as file:
        json.dump(data, file, indent=4)


# ==================================================
# REQUIREMENT PARSING
# ==================================================

def load_requirements():
    if not REQUIREMENTS_FILE.exists():
        raise FileNotFoundError(REQUIREMENTS_FILE)

    requirements = defaultdict(list)
    invalid_lines = []

    # utf-8-sig also handles files containing a UTF-8 BOM.
    with REQUIREMENTS_FILE.open("r", encoding="utf-8-sig") as file:
        for line_number, raw_line in enumerate(file, start=1):

            line = raw_line.strip()

            if not line or line.startswith("#") or line.startswith("-"):
                continue

            try:
                requirement = Requirement(line)
                package = canonicalize_name(requirement.name)

                requirements[package].append({
                    "line": line_number,
                    "raw": line,
                    "specifier": str(requirement.specifier),
                    "requirement": requirement
                })

            except Exception as error:
                invalid_lines.append({
                    "line": line_number,
                    "value": line,
                    "error": str(error)
                })

    return requirements, invalid_lines


# ==================================================
# SBOM PARSING
# ==================================================

def load_sbom_versions(sbom):
    versions = {}

    for component in sbom.get("components", []):
        name = component.get("name")

        if not name:
            continue

        package = canonicalize_name(name)

        versions[package] = component.get("version")

    return versions


# ==================================================
# REQUIREMENT ANALYSIS
# ==================================================

def analyse_requirement(package, entries):

    exact_versions = set()

    for entry in entries:
        requirement = entry["requirement"]

        for specifier in requirement.specifier:
            if specifier.operator == "===":
                exact_versions.add(specifier.version)

            elif (
                specifier.operator == "=="
                and "*" not in specifier.version
            ):
                exact_versions.add(specifier.version)

    has_conflict = len(exact_versions) > 1

    if has_conflict:
        reason = (
            "Multiple different exact version pins were found "
            "for the same package."
        )
    elif len(entries) > 1:
        reason = (
            "Multiple declarations exist. Their constraints "
            "will be checked against each candidate version."
        )
    else:
        reason = "Requirements are consistent."

    return {
        "package": package,
        "declaration_count": len(entries),
        "declarations": [
            {
                "line": entry["line"],
                "requirement": entry["raw"]
            }
            for entry in entries
        ],
        "conflict_detected": has_conflict,
        "analysis": reason
    }


# ==================================================
# VERSION VALIDATION
# ==================================================

def validate_candidate(candidate, entries):

    try:
        version = Version(str(candidate))
    except (InvalidVersion, TypeError):
        return {
            "status": "NOT_VERIFIABLE",
            "reason": "Invalid or missing candidate version."
        }

    if not entries:
        return {
            "status": "NOT_VERIFIABLE",
            "reason": "No direct requirement declaration found."
        }

    applicable_requirements = []
    conflicts = []

    for entry in entries:

        requirement = entry["requirement"]

        if requirement.url:
            return {
                "status": "NOT_VERIFIABLE",
                "reason": (
                    "Direct URL dependency cannot be validated "
                    "using version constraints alone."
                )
            }

        if requirement.marker and not requirement.marker.evaluate():
            continue

        applicable_requirements.append(entry["raw"])

        if requirement.specifier and version not in requirement.specifier:
            conflicts.append(entry["raw"])

    if conflicts:
        return {
            "status": "CONFLICT",
            "reason": (
                "Candidate does not satisfy all applicable "
                "declared requirements."
            ),
            "conflicting_requirements": conflicts
        }

    if not applicable_requirements:
        return {
            "status": "NOT_VERIFIABLE",
            "reason": (
                "No applicable requirement declaration exists "
                "for the current environment."
            )
        }

    return {
        "status": "COMPATIBLE",
        "reason": (
            "Candidate satisfies all applicable direct "
            "requirement constraints."
        ),
        "conflicting_requirements": []
    }


# ==================================================
# SUMMARY HELPERS
# ==================================================

def new_summary():
    return {
        "COMPATIBLE": 0,
        "CONFLICT": 0,
        "NOT_VERIFIABLE": 0
    }


def update_summary(summary, validation):
    status = validation["status"]
    summary[status] += 1


# ==================================================
# MAIN COMPATIBILITY ENGINE
# ==================================================

def generate_compatibility_report():

    requirements, invalid_lines = load_requirements()

    sbom = load_json(SBOM_FILE)
    remediation = load_json(REMEDIATION_FILE, required=False)

    sbom_versions = load_sbom_versions(sbom)

    remediation_packages = {
        canonicalize_name(item["package"]): item
        for item in remediation.get("packages", [])
        if item.get("package")
    }

    # Analyse every package found in requirements or SBOM.
    all_packages = sorted(
        set(requirements.keys()) | set(sbom_versions.keys())
    )

    requirement_analysis = []

    for package in all_packages:
        entries = requirements.get(package, [])

        if entries:
            requirement_analysis.append(
                analyse_requirement(package, entries)
            )

    package_results = []

    declared_summary = new_summary()
    remediation_summary = new_summary()

    for package in all_packages:

        entries = requirements.get(package, [])
        declared_version = sbom_versions.get(package)

        requirement_info = next(
            (
                item for item in requirement_analysis
                if item["package"] == package
            ),
            None
        )

        # PATH A: Independent declared dependency validation.
        if declared_version is not None:
            declared_validation = validate_candidate(
                declared_version,
                entries
            )
            update_summary(declared_summary, declared_validation)

        else:
            declared_validation = {
                "status": "NOT_VERIFIABLE",
                "reason": "No declared version found in the SBOM."
            }
            update_summary(declared_summary, declared_validation)

        # PATH B: Vulnerability remediation candidate validation.
        package_data = remediation_packages.get(package, {})

        candidates = []

        for recommendation in package_data.get(
            "all_candidate_recommendations", []
        ):

            candidate = recommendation.get("candidate_version")

            if not candidate:
                continue

            validation = validate_candidate(candidate, entries)

            update_summary(remediation_summary, validation)

            candidates.append({
                "candidate_version": candidate,
                "resolved_vulnerabilities":
                    recommendation.get("resolved_count", 0),
                "unresolved_vulnerabilities":
                    recommendation.get("unresolved_count", 0),
                "same_branch_as_declared":
                    recommendation.get("same_branch_as_declared"),
                "compatibility": validation
            })

        package_results.append({
            "package": package,
            "declared_version": declared_version,
            "version_source": "SBOM declaration",
            "declared_version_compatibility": declared_validation,
            "declared_requirements": [
                entry["raw"] for entry in entries
            ],
            "requirement_conflict": (
                requirement_info["conflict_detected"]
                if requirement_info else False
            ),
            "requirement_analysis": (
                requirement_info["analysis"]
                if requirement_info else "No direct requirement found."
            ),
            "remediation_candidate_count": len(candidates),
            "remediation_candidates": candidates
        })

    # Overall validation count includes both analysis paths.
    overall_summary = {
        status: declared_summary[status] + remediation_summary[status]
        for status in declared_summary
    }

    report = {
        "project": "Software Supply Chain Threat Detection",
        "module": "Dependency Compatibility Validation Engine",
        "generated_at": datetime.now(timezone.utc).isoformat(),

        "validation_scope": (
            "Direct dependency version constraints only. "
            "Transitive dependency resolution, package installation "
            "and runtime compatibility are not verified."
        ),

        "requirements_file": str(REQUIREMENTS_FILE),

        "total_packages_analysed": len(package_results),

        "invalid_requirement_lines": invalid_lines,

        "requirement_analysis": requirement_analysis,

        "compatibility_summary": overall_summary,

        "declared_dependency_summary": declared_summary,

        "remediation_candidate_summary": remediation_summary,

        "packages": package_results
    }

    save_json(OUTPUT_FILE, report)

    # ==================================================
    # CONSOLE OUTPUT
    # ==================================================

    print("\n===== DEPENDENCY COMPATIBILITY ENGINE =====")

    print("Packages analysed:", len(package_results))

    print("\nPATH A: DECLARED DEPENDENCY VALIDATION")

    for status, count in declared_summary.items():
        print(f"{status}: {count}")

    print("\nPATH B: REMEDIATION CANDIDATE VALIDATION")

    for status, count in remediation_summary.items():
        print(f"{status}: {count}")

    print("\nPACKAGE ANALYSIS:")

    for package in package_results:

        print(f"\nPackage: {package['package']}")
        print("Declared version:", package["declared_version"])

        print(
            "Declared version compatibility:",
            package["declared_version_compatibility"]["status"]
        )

        print(
            "Requirement conflict:",
            package["requirement_conflict"]
        )

        for candidate in package["remediation_candidates"]:
            print(
                f"  Candidate {candidate['candidate_version']}: "
                f"{candidate['compatibility']['status']}"
            )

    print("\nReport saved to:", OUTPUT_FILE)

    return report


if __name__ == "__main__":
    generate_compatibility_report()
