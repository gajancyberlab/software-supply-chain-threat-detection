\# Software Supply Chain Threat Detection Platform



A Python-based cybersecurity project designed to identify known vulnerabilities in software dependencies, generate a Software Bill of Materials (SBOM), assess package risks, correlate vulnerabilities, and evaluate remediation candidates.



The project combines vulnerability intelligence, dependency analysis, risk prioritization, and a web-based Security Operations Center (SOC) dashboard.



\## Project Overview



Modern applications depend on third-party libraries and packages. Vulnerable or outdated dependencies can introduce security risks into software projects.



This platform helps analyze direct project dependencies by integrating the Open Source Vulnerabilities (OSV) database with custom security analysis engines.



\### Key Objectives



\- Generate a CycloneDX Software Bill of Materials (SBOM).

\- Identify known vulnerabilities in software dependencies.

\- Correlate vulnerability findings with SBOM components.

\- Calculate package and overall security risk scores.

\- Recommend potential remediation versions.

\- Validate dependency version constraints.

\- Prioritize packages for remediation.

\- Display security findings through a web-based dashboard.



\## Architecture



The platform consists of the following modules:



| Module | Responsibility |

|---|---|

| SBOM Engine | Generates a CycloneDX SBOM from project requirements. |

| Vulnerability Engine | Queries the OSV vulnerability database and evaluates affected versions. |

| Correlation Engine | Matches vulnerability findings with SBOM components. |

| Risk Engine | Calculates custom risk scores and package priorities. |

| Remediation Engine | Evaluates remediation candidates and dependency compatibility. |

| Dashboard | Displays security analysis through a Flask-based SOC interface. |



\## Features



\### 1. SBOM Generation

\- Generates SBOM in CycloneDX 1.5 format.

\- Extracts direct dependencies and their pinned versions.

\- Normalizes package names and removes duplicate entries.



\### 2. Vulnerability Detection

\- Integrates with the OSV vulnerability database.

\- Checks known vulnerabilities in supported Python dependencies.

\- Evaluates affected version ranges.

\- Extracts available fixed versions.

\- Identifies vulnerability severity using CVSS information where available.

\- Deduplicates vulnerability records using vulnerability IDs and aliases.



\### 3. SBOM Vulnerability Correlation

\- Matches vulnerability findings with SBOM components.

\- Separates matched and unmatched findings.

\- Identifies affected software packages.



\### 4. Risk Assessment

\- Calculates an overall project risk score.

\- Provides severity-based vulnerability statistics.

\- Evaluates package-level risk.

\- Generates remediation recommendations.



\*\*Note:\*\* The platform uses a custom weighted severity scoring method. Its risk score is not an official CVSS score.



\### 5. Remediation Intelligence

\- Extracts potential fixed versions from vulnerability information.

\- Evaluates remediation candidates.

\- Groups candidate versions by release branch.

\- Identifies resolved and unresolved vulnerability counts.



\### 6. Remediation Prioritization

\- Assigns remediation priorities to affected packages.

\- Categorizes packages into CRITICAL, URGENT, HIGH, MEDIUM, and LOW priorities.

\- Provides reasons and recommended remediation actions.



\### 7. Dependency Compatibility Validation

Includes two validation paths:



\- \*\*Path A – Declared Dependency Validation:\*\* Checks whether SBOM package versions satisfy applicable direct requirements.

\- \*\*Path B – Remediation Candidate Validation:\*\* Checks whether proposed remediation versions satisfy applicable direct requirements.



Also identifies conflicting declarations and invalid requirement lines.



\### 8. SOC Dashboard

\- Security overview and risk statistics.

\- Vulnerability analytics.

\- SBOM explorer.

\- Dependency compatibility monitor.

\- Remediation priority information.

\- Security report exports.



\## Technology Stack



\- \*\*Programming Language:\*\* Python

\- \*\*Web Framework:\*\* Flask

\- \*\*Frontend:\*\* HTML, CSS, JavaScript

\- \*\*Data Format:\*\* JSON

\- \*\*SBOM Standard:\*\* CycloneDX 1.5

\- \*\*Vulnerability Intelligence:\*\* OSV API

\- \*\*Version Handling:\*\* Packaging

\- \*\*Severity Analysis:\*\* CVSS

\- \*\*Testing:\*\* Python unittest



\## Project Structure



```text

Software-Supply-Chain-Threat-Detection/

│

├── correlation\_engine/

│   └── sbom\_correlator.py

│

├── dashboard/

│   ├── app.py

│   └── templates/

│       └── index\_html.html

│

├── remediation\_engine/

│   ├── dependency\_compatibility.py

│   ├── remediation\_advisor.py

│   └── remediation\_prioritizer.py

│

├── reports/

│   ├── sbom.json

│   ├── vulnerability\_report.json

│   ├── sbom\_vulnerability\_report.json

│   ├── risk\_assessment.json

│   ├── remediation\_report.json

│   ├── remediation\_priority\_report.json

│   └── dependency\_compatibility\_report.json

│

├── risk\_engine/

│   └── risk\_scorer.py

│

├── sbom\_engine/

│   └── sbom\_generator.py

│

├── vulnerability\_engine/

│   ├── osv\_checker.py

│   └── test\_osv\_checker.py

│

├── requirements.txt

└── README.md

```



\## Installation



\### Prerequisites



\- Python installed on your system.

\- pip package manager.

\- Internet connection for OSV vulnerability database queries.



\### 1. Clone the Repository



```bash

git clone https://github.com/YOUR-USERNAME/Software-Supply-Chain-Threat-Detection.git

```



```bash

cd Software-Supply-Chain-Threat-Detection

```



Replace `YOUR-USERNAME` with your GitHub username.



\### 2. Create a Virtual Environment



Windows PowerShell:



```powershell

python -m venv venv

```



Activate it:



```powershell

.\\venv\\Scripts\\Activate.ps1

```



\### 3. Install Dependencies



```powershell

python -m pip install -r requirements.txt

```



\## Usage



Run the analysis modules from the project root directory in the following order.



\*\*Step 1 – Generate SBOM\*\*



```powershell

python .\\sbom\_engine\\sbom\_generator.py

```



\*\*Step 2 – Scan Dependencies for Vulnerabilities\*\*



```powershell

python .\\vulnerability\_engine\\osv\_checker.py

```



\*\*Step 3 – Correlate Vulnerabilities with SBOM\*\*



```powershell

python .\\correlation\_engine\\sbom\_correlator.py

```



\*\*Step 4 – Perform Risk Assessment\*\*



```powershell

python .\\risk\_engine\\risk\_scorer.py

```



\*\*Step 5 – Generate Remediation Recommendations\*\*



```powershell

python .\\remediation\_engine\\remediation\_advisor.py

```



\*\*Step 6 – Prioritize Remediation\*\*



```powershell

python .\\remediation\_engine\\remediation\_prioritizer.py

```



\*\*Step 7 – Validate Dependency Compatibility\*\*



```powershell

python .\\remediation\_engine\\dependency\_compatibility.py

```



\*\*Step 8 – Launch the SOC Dashboard\*\*



```powershell

python .\\dashboard\\app.py

```



Open the following URL in your browser:



http://127.0.0.1:5000



\## Unit Testing



Run the vulnerability engine unit tests:



```powershell

python -m unittest discover -s vulnerability\_engine -p "test\_\*.py" -v

```



The current test suite contains eight tests covering version range validation, open-ended ranges, boundary conditions, package name normalization, vulnerability deduplication, and malformed or missing version ranges.



\## Generated Reports



The platform generates the following JSON reports inside the `reports/` directory:



| Report | Description |

|---|---|

| `sbom.json` | Software component inventory |

| `vulnerability\_report.json` | OSV vulnerability scan results |

| `sbom\_vulnerability\_report.json` | SBOM correlation results |

| `risk\_assessment.json` | Project and package risk assessment |

| `remediation\_report.json` | Remediation candidate analysis |

| `remediation\_priority\_report.json` | Package remediation priorities |

| `dependency\_compatibility\_report.json` | Dependency compatibility results |



\## Limitations



\- Vulnerability scanning currently focuses on exactly pinned dependencies in `requirements.txt`.

\- The platform analyzes direct dependencies; complete transitive dependency resolution is not implemented.

\- Dependency compatibility validation checks version constraints rather than installing packages or testing runtime behavior.

\- Remediation candidates are evaluated using available vulnerability fix information and version-branch logic; they are not automatically installed or runtime-tested.

\- Risk scoring is a custom assessment method and should not be treated as a replacement for CVSS or a complete security assessment.

\- Vulnerability detection depends on the availability and accuracy of external OSV data.



\## Future Enhancements



\- Support additional package ecosystems.

\- Implement transitive dependency analysis.

\- Integrate automated dependency update testing.

\- Add vulnerability trend tracking.

\- Introduce CI/CD pipeline integration.

\- Add downloadable PDF security reports.

\- Improve automated remediation validation.



\## Disclaimer



This project is developed for educational and cybersecurity research purposes. Vulnerability findings and remediation recommendations should be independently verified before making changes to production software.



\## Author



\*\*Cybersecurity Portfolio Project\*\*



Developed using Python, Flask, OSV vulnerability intelligence, and custom software supply chain security analysis engines.

