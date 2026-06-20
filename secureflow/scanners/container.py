import os
import re
import subprocess
import json
import logging

def check_docker_daemon():
    """Verify if the Docker daemon is running on the system."""
    try:
        result = subprocess.run(["docker", "info"], capture_output=True, text=True, shell=True)
        return result.returncode == 0
    except Exception:
        return False

def analyze_dockerfile_statically(filepath, rel_path):
    """Run static linter rules on a Dockerfile."""
    findings = []
    
    # Static check flags
    has_user = False
    has_healthcheck = False
    is_root = True
    
    try:
        with open(filepath, "r", encoding="utf-8") as f:
            for line_num, line in enumerate(f, 1):
                line_clean = line.strip()
                # Skip comments or empty lines
                if not line_clean or line_clean.startswith("#"):
                    continue
                
                # Check base image
                if line_clean.upper().startswith("FROM "):
                    base_image = line_clean[5:].strip()
                    # Check for latest tag
                    if ":latest" in base_image or ":" not in base_image:
                        findings.append({
                            "scanner": "container",
                            "file": rel_path,
                            "line": line_num,
                            "severity": "Medium",
                            "type": "Insecure Base Image Tag",
                            "description": f"Dockerfile uses tag ':latest' or no tag for base image '{base_image}'. Use a specific pinned version.",
                            "snippet": line_clean
                        })
                    # Check for outdated base images
                    outdated_images = ["ubuntu:18.04", "ubuntu:16.04", "python:3.6", "python:3.7", "node:10", "node:12", "alpine:3.10"]
                    for old_img in outdated_images:
                        if old_img in base_image:
                            findings.append({
                                "scanner": "container",
                                "file": rel_path,
                                "line": line_num,
                                "severity": "High",
                                "type": "Outdated Base Image",
                                "description": f"Dockerfile uses old/outdated base image '{base_image}'. This base image contains numerous unpatched OS vulnerabilities.",
                                "snippet": line_clean
                            })

                # Check for User instruction
                if line_clean.upper().startswith("USER "):
                    user_val = line_clean[5:].strip().lower()
                    has_user = True
                    if user_val in ["root", "0"]:
                        is_root = True
                    else:
                        is_root = False
                        
                # Check for Healthcheck instruction
                if line_clean.upper().startswith("HEALTHCHECK "):
                    has_healthcheck = True

                # Check for exposed credentials in ENV or ARG
                if line_clean.upper().startswith("ENV ") or line_clean.upper().startswith("ARG "):
                    # Simple regex for credentials in assignments
                    cred_patterns = [r"api_?key", r"password", r"secret", r"token", r"pwd"]
                    for cred in cred_patterns:
                        if re.search(cred, line_clean, re.IGNORECASE) and "=" in line_clean:
                            findings.append({
                                "scanner": "container",
                                "file": rel_path,
                                "line": line_num,
                                "severity": "Critical",
                                "type": "Hardcoded Credentials in Dockerfile",
                                "description": f"Do not store sensitive credentials in Dockerfile ENV or ARG instructions.",
                                "snippet": line_clean
                            })
                            
        # Final assessments based on Dockerfile structure
        if not has_user or (has_user and is_root):
            findings.append({
                "scanner": "container",
                "file": rel_path,
                "line": None,
                "severity": "High",
                "type": "Root Execution Privilege",
                "description": "Container runs as root. An attacker who gains access could compromise the host system. Add a non-root USER instruction.",
                "snippet": "No USER instruction or runs as root"
            })
            
        if not has_healthcheck:
            findings.append({
                "scanner": "container",
                "file": rel_path,
                "line": None,
                "severity": "Low",
                "type": "Missing Healthcheck",
                "description": "No HEALTHCHECK instruction defined. The orchestrator cannot automatically detect if the container is healthy.",
                "snippet": "No HEALTHCHECK instruction"
            })
            
    except Exception as e:
        logging.error(f"Container Scan: Failed static analysis of {filepath}: {e}")
        
    return findings

def run_container_scan(target_dir, exclude_paths=None):
    if exclude_paths is None:
        exclude_paths = []
    findings = []
    
    # Find all Dockerfiles
    dockerfiles = []
    for root, _, files in os.walk(target_dir):
        for file in files:
            if file.lower() == "dockerfile" or file.lower().endswith(".dockerfile"):
                dockerfiles.append(os.path.join(root, file))
                
    if not dockerfiles:
        logging.info("Container Scan: No Dockerfiles found.")
        return findings

    # Always perform static linter analysis
    for dockerfile in dockerfiles:
        rel_path = os.path.relpath(dockerfile, target_dir)
        logging.info(f"Container Scan: Running static linter on {rel_path}...")
        findings.extend(analyze_dockerfile_statically(dockerfile, rel_path))

    # Optional: Run Trivy scan if Docker daemon is active
    if check_docker_daemon():
        logging.info("Docker daemon is active! Attempting Trivy container vulnerability scan...")
        for dockerfile in dockerfiles:
            rel_path = os.path.relpath(dockerfile, target_dir)
            abs_dir = os.path.dirname(os.path.abspath(dockerfile))
            
            try:
                # We pull Trivy container image if not cached, then scan the Dockerfile's directory
                # We map the local directory containing the Dockerfile to /workspace inside Trivy
                cmd = [
                    "docker", "run", "--rm", 
                    "-v", f"{abs_dir}:/workspace", 
                    "aquasec/trivy", "config", "--format", "json", "/workspace"
                ]
                result = subprocess.run(cmd, capture_output=True, text=True, shell=True)
                
                if result.stdout:
                    trivy_report = json.loads(result.stdout)
                    # Trivy config scan returns "Results"
                    for res in trivy_report.get("Results", []):
                        for vuln in res.get("Misconfigurations", []):
                            severity_mapping = {
                                "CRITICAL": "Critical",
                                "HIGH": "High",
                                "MEDIUM": "Medium",
                                "LOW": "Low"
                            }
                            findings.append({
                                "scanner": "container",
                                "file": rel_path,
                                "line": vuln.get("CauseMetadata", {}).get("StartLine"),
                                "severity": severity_mapping.get(vuln.get("Severity"), "Medium"),
                                "type": f"Trivy: {vuln.get('Title')}",
                                "description": vuln.get("Description") + f" (ID: {vuln.get('ID')})",
                                "snippet": vuln.get("Message")
                            })
                    logging.info(f"Container Scan: Completed Trivy config scan on {rel_path}.")
            except Exception as e:
                logging.warning(f"Container Scan: Trivy config scan failed via Docker ({e}). Fallback static analysis used.")
    else:
        logging.info("Docker daemon is not running. Skipping Trivy container vulnerability scan.")
        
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
