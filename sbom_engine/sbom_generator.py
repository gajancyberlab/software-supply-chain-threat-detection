
import json
import re
from pathlib import Path
from datetime import datetime, timezone

PROJECT_ROOT = Path(__file__).resolve().parent.parent
REQUIREMENTS_FILE = PROJECT_ROOT / "requirements.txt"
OUTPUT_DIR = PROJECT_ROOT / "reports"

OUTPUT_DIR.mkdir(exist_ok=True)


def generate_sbom():

    if not REQUIREMENTS_FILE.exists():
        print("requirements.txt not found!")
        return

    components = []
    seen = set()


    with REQUIREMENTS_FILE.open(encoding="utf-8-sig") as file:
        for line in file:
            line = line.strip()

            if not line or line.startswith("#") or line.startswith("-"):
                continue

            match = re.match(
                r"^([A-Za-z0-9_.-]+)\s*==\s*([^\s;]+)",
                line
            )

            if not match:
                print("Skipped:", line)
                continue

            name, version = match.groups()
            key = (name.lower(), version)

            if key in seen:
                continue

            seen.add(key)

            components.append({
                "type": "library",
                "name": name,
                "version": version
            })


    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tools": [
                {
                    "vendor": "Custom",
                    "name": "Software Supply Chain Threat Detection Platform"
                }
            ]
        },
        "components": components
    }

    output_file = OUTPUT_DIR / "sbom.json"

    with output_file.open("w", encoding="utf-8") as file:
        json.dump(sbom, file, indent=4)

    print("\n===== SBOM GENERATION =====")
    print("Total unique packages:", len(components))

    for component in components:
        print(
            component["name"],
            component["version"]
        )

    print("\nSBOM saved:", output_file)


if __name__ == "__main__":
    generate_sbom()
