import os
import re
import subprocess
import json
import logging

# Curated catalog of known high-profile CVEs for fallback scanning.
# Serves as a quick, zero-install, reliable offline check.
VULNERABILITY_CATALOG = {
    "flask": [
        {
            "max_version": "1.1.2",
            "cve": "CVE-2023-30861",
            "severity": "High",
            "description": "Flask session cookie signature disclosure vulnerability. Can allow session hijacking."
        },
        {
            "max_version": "0.12.3",
            "cve": "CVE-2018-1000656",
            "severity": "Medium",
            "description": "Flask JSON encoding vulnerability that could cause denial of service."
        }
    ],
    "requests": [
        {
            "max_version": "2.20.0",
            "cve": "CVE-2018-18074",
            "severity": "Medium",
            "description": "Requests redirects credentials leak to other hosts on subsequent requests."
        },
        {
            "max_version": "2.31.0",
            "cve": "CVE-2023-32681",
            "severity": "High",
            "description": "Requests vulnerable to HTTPS session leaks when sharing connections via proxy."
        }
    ],
    "pyyaml": [
        {
            "max_version": "5.3.1",
            "cve": "CVE-2020-14343",
            "severity": "Critical",
            "description": "PyYAML Loader vulnerability allowing arbitrary python code execution through unsafe loading."
        }
    ],
    "django": [
        {
            "max_version": "3.2.18",
            "cve": "CVE-2023-31047",
            "severity": "High",
            "description": "Django bypass of validation on UploadedFile names, leading to potential path traversal."
        }
    ],
    "jinja2": [
        {
            "max_version": "2.11.2",
            "cve": "CVE-2020-28493",
            "severity": "Medium",
            "description": "ReDoS (Regular Expression Denial of Service) in jinja2 via compiling of user-controlled patterns."
        }
    ],
    "urllib3": [
        {
            "max_version": "1.26.16",
            "cve": "CVE-2023-45803",
            "severity": "High",
            "description": "urllib3 does not remove authorization headers when redirected to a different origin."
        }
    ]
}

def parse_version(version_str):
    """Parse version string into a tuple of integers for comparison."""
    # Strip any pre-release suffix (like a1, b2, post, dev)
    clean_version = re.split(r'[a-zA-Z]', version_str)[0]
    parts = []
    for x in clean_version.split('.'):
        try:
            parts.append(int(x))
        except ValueError:
            parts.append(0)
    return tuple(parts)

def is_vulnerable(version_str, max_version_str):
    """Check if version_str <= max_version_str."""
    try:
        v1 = parse_version(version_str)
        v2 = parse_version(max_version_str)
        return v1 <= v2
    except Exception:
        return False

def parse_requirements(filepath):
    """Parse requirements.txt into a dict of {pkg_name: version}."""
    dependencies = {}
    if not os.path.exists(filepath):
        return dependencies
        
    pattern = r'^([a-zA-Z0-9_\-]+)\s*(?:==|>=|<=|>|<|~=)\s*([a-zA-Z0-9_\-\.]+).*$'
    
    try:
        with open(filepath, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                # Skip comments or empty lines
                if not line or line.startswith("#") or line.startswith("-"):
                    continue
                match = re.match(pattern, line)
                if match:
                    pkg_name = match.group(1).lower()
                    version = match.group(2)
                    dependencies[pkg_name] = version
    except Exception as e:
        logging.error(f"Dependency Scan: Error reading requirements file {filepath}: {e}")
        
    return dependencies

def run_dependency_scan(target_dir, exclude_paths=None):
    if exclude_paths is None:
        exclude_paths = []
    findings = []
    
    # Locate requirements.txt files
    req_files = []
    for root, _, files in os.walk(target_dir):
        if "requirements.txt" in files:
            req_files.append(os.path.join(root, "requirements.txt"))
            
    if not req_files:
        logging.info("Dependency Scan: No requirements.txt found.")
        return findings

    # Try pip-audit
    pip_audit_success = False
    for req_file in req_files:
        rel_path = os.path.relpath(req_file, target_dir)
        try:
            # Run pip-audit for this requirements file
            cmd = ["pip-audit", "-r", req_file, "-f", "json"]
            result = subprocess.run(cmd, capture_output=True, text=True, shell=False, timeout=5)
            # pip-audit returns non-zero if vulnerabilities are found, but we check if we got output
            if result.stdout:
                report = json.loads(result.stdout)
                # pip-audit format: list of dependencies, some with "vulns"
                # Newer versions format: {"dependencies": [...]}
                dependencies_list = report.get("dependencies", report) if isinstance(report, dict) else report
                
                for item in dependencies_list:
                    pkg_name = item.get("name")
                    version = item.get("version")
                    vulns = item.get("vulns", [])
                    
                    for vuln in vulns:
                        findings.append({
                            "scanner": "dependency",
                            "file": rel_path,
                            "line": None,
                            "severity": "High" if "CVE" in vuln.get("id", "") else "Medium",  # pip-audit doesn't always provide severity, default to High/Medium
                            "type": f"Vulnerable Dependency: {pkg_name}",
                            "description": f"Package '{pkg_name}' version {version} is vulnerable to {vuln.get('id')}: {vuln.get('description')}",
                            "snippet": f"{pkg_name}=={version}"
                        })
                pip_audit_success = True
                logging.info(f"Dependency Scan: Completed pip-audit successfully on {rel_path}.")
        except Exception as e:
            logging.warning(f"Dependency Scan: pip-audit run failed on {rel_path} ({e}). Falling back to catalog.")

    # Fallback to local catalog
    if not pip_audit_success:
        for req_file in req_files:
            rel_path = os.path.relpath(req_file, target_dir)
            dependencies = parse_requirements(req_file)
            
            for pkg, ver in dependencies.items():
                if pkg in VULNERABILITY_CATALOG:
                    for vuln in VULNERABILITY_CATALOG[pkg]:
                        if is_vulnerable(ver, vuln["max_version"]):
                            findings.append({
                                "scanner": "dependency",
                                "file": rel_path,
                                "line": None,
                                "severity": vuln["severity"],
                                "type": "Vulnerable Dependency",
                                "description": f"Package '{pkg}' (found version: {ver}) is vulnerable to {vuln['cve']} (affects <= {vuln['max_version']}): {vuln['description']}",
                                "snippet": f"{pkg}=={ver}"
                            })
                            
    # Post-filtering exclusions
    if exclude_paths:
        normalized_excludes = [ex.replace("\\", "/") for ex in exclude_paths]
        filtered = []
        for f in findings:
            normalized_file = f["file"].replace("\\", "/")
            if not any(ex in normalized_file for ex in normalized_excludes):
                filtered.append(f)
        findings = filtered

    return findings
