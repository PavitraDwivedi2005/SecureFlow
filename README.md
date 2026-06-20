# PipelineShield (SecureFlow)

PipelineShield is a lightweight DevSecOps CLI orchestrator and dashboard designed to run security analysis checks and enforce quality-gate criteria in CI/CD environments. It scans code bases, dependencies, container definitions, and configurations, blocking pipeline execution (via exit code signaling) if the findings violate defined security thresholds.

---

## Architecture Overview

```
                      +---------------------------------------+
                      |          Developer Commit / Push      |
                      +---------------------------------------+
                                          |
                                          v
                      +---------------------------------------+
                      |            CI/CD Pipeline             |
                      +---------------------------------------+
                                          |
                                          v
                      +---------------------------------------+
                      |         secureflow CLI Runner         |
                      |  Reads: secureflow.yaml config policy |
                      +---------------------------------------+
                                          |
        +------------------+--------------+------------------+------------------+
        |                  |                                 |                  |
        v                  v                                 v                  v
+--------------+   +---------------+                 +--------------+   +---------------+
|  SAST Scan   |   |  Dependency   |                 | Secrets Scan |   |Container Scan |
|  - Bandit    |   |  - pip-audit  |                 | - Regex      |   |- Static Linter|
|  - Custom AST|   |  - Local CVEs |                 | - Entropy    |   |- Trivy        |
+--------------+   +---------------+                 +--------------+   +---------------+
        |                  |                                 |                  |
        +------------------+--------------+------------------+------------------+
                                          | (Consolidates findings)
                                          v
                      +---------------------------------------+
                      |         Policy Gate Evaluation        |
                      |  - Score calculation (0-100)          |
                      |  - Severity threshold verification    |
                      +---------------------------------------+
                                   /             \
                   Gate Passed    /               \   Gate Failed
                   (Exit Code 0) /                 \  (Exit Code 1)
                                v                   v
                     [Allow Deployment]       [Block Pipeline]
                                \                   /
                                 v                 v
                      +---------------------------------------+
                      |    FastAPI Central Security DB        |
                      |    - sqlite3 / SQLite storage         |
                      |    - View metrics via dashboard Web UI|
                      +---------------------------------------+
```

---

## System Components

### 1. Security Scanners
*   **Static Application Security Testing (SAST)**: Uses `bandit` to identify code flaws. If `bandit` is unavailable, it falls back to a custom AST parsing scanner that traverses the source tree to detect unsafe operations (e.g. `eval`, `exec`, `os.system`, `subprocess` invocation with `shell=True`, and insecure deserialization).
*   **Dependency Auditing**: Runs `pip-audit` to cross-reference dependencies against the PyPI vulnerability database. If network access is blocked or the command times out (5-second limit), it falls back to an offline matching catalog containing curated high-profile CVEs for libraries like `Flask`, `PyYAML`, `requests`, and `Django`.
*   **Secret Detection**: Evaluates lines for known credential signatures (AWS keys, Slack webhooks, Private keys) and applies Shannon Entropy checks on assignments to detect passwords and database connection strings.
*   **Container Security**: Scans `Dockerfile` definitions statically for bad practices (e.g. running containers as `root`, missing health checks, missing pinned image tags, or storing secrets in environmental variables). Runs a comprehensive container scan using `Trivy` via the local Docker daemon if it is running.

### 2. The Quality Gate (`gate.py`)
Calculates a numerical risk score (0 to 100) using a weighted deduction model:
*   **Critical finding**: Deduct 25 points.
*   **High finding**: Deduct 15 points.
*   **Medium finding**: Deduct 10 points.
*   **Low finding**: Deduct 5 points.

The final score and individual counts are checked against parameters defined in `secureflow.yaml`. If any threshold is breached, the script signals a failure verdict.

### 3. FastAPI Dashboard Server
Aggregates and persists reports into a local `secureflow.db` database. It hosts an interactive Web UI displaying metrics, historical trends, and details for each vulnerability.

---

## Installation

Ensure you have Python 3.10+ installed.

```bash
# Clone the repository and navigate to root directory
cd SecureFlow

# Install dependencies and CLI package in editable mode
pip install -r requirements.txt
pip install -e .
```

---

## Configuration Reference (`secureflow.yaml`)

Define policy thresholds and path exemptions in `secureflow.yaml` at the root of the project:

```yaml
gate:
  min_score: 80                  # Fails if security score drops below this
  fail_on_critical: true         # Fails if any critical vulnerability is found
  fail_on_high: true             # Fails if any high vulnerability is found
  max_medium_findings: 3         # Fails if medium findings exceed this limit

scanners:
  sast:
    enabled: true
    exclude_paths:               # Directories skipped by SAST & Secret scanners
      - venv
      - .git
      - tests
      - dist
      - build
      - mock_app
      - mock_app_secure
  dependency:
    enabled: true
  secrets:
    enabled: true
  container:
    enabled: true
```

---

## CLI Usage

Run the scanner via the `secureflow` command:

```bash
# Scan the current directory
secureflow

# Scan a target directory and upload results to the dashboard server
secureflow --path ./my_application --upload http://127.0.0.1:8000

# Exclude specific folders from scanning
secureflow --path . --exclude "tests,docs,experimental"
```

### Parameters
*   `-p`, `--path`: Target directory path to analyze (defaults to current directory).
*   `-c`, `--config`: Explicit path to a `secureflow.yaml` policy file.
*   `-u`, `--upload`: Base URL of the running dashboard server (results are uploaded if specified).
*   `--exclude`: Additional comma-separated directory names to exclude.

---

## Dashboard Server Setup

Start the central reporting dashboard:

```bash
python server/main.py
```

The Web UI will be available at `http://127.0.0.1:8000/`.

### API Endpoints
*   `POST /api/reports`: Submits a JSON report matching the scanner structure.
*   `GET /api/reports`: Lists summaries of all uploaded scans.
*   `GET /api/reports/{id}`: Retrieves details and specific findings for a scan ID.
*   `DELETE /api/reports/{id}`: Deletes a scan from history.

---

## CI/CD Integration (GitHub Actions)

Add this workflow file to `.github/workflows/secureflow.yml` in your target repository to enforce security checks on every code change:

```yaml
name: Security Quality Gate

on:
  push:
    branches: [ main, dev ]
  pull_request:
    branches: [ main ]

jobs:
  quality-gate:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout Code
        uses: actions/checkout@v3

      - name: Setup Python
        uses: actions/setup-python@v4
        with:
          python-version: '3.11'

      - name: Install Dependencies & Tooling
        run: |
          pip install --upgrade pip
          pip install -e .

      - name: Execute Security Gate
        run: |
          # The step will fail and halt the pipeline if the gate fails (exit code 1)
          secureflow --path . --exclude "tests,mock_app"
```
