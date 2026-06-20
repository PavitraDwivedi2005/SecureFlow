import os
import sys
import json
import argparse
import logging
import requests
from secureflow.config import load_config
from secureflow.scanners.sast import run_sast_scan
from secureflow.scanners.secrets import run_secrets_scan
from secureflow.scanners.dependency import run_dependency_scan
from secureflow.scanners.container import run_container_scan
from secureflow.gate import evaluate_gate
from secureflow.report import generate_report

# Configure basic logging
logging.basicConfig(
    level=logging.INFO,
    format="[%(asctime)s] %(levelname)s: %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S"
)

# Colors for terminal styling
class TermColors:
    HEADER = '\033[95m'
    BLUE = '\033[94m'
    CYAN = '\033[96m'
    GREEN = '\033[92m'
    WARNING = '\033[93m'
    FAIL = '\033[91m'
    ENDC = '\033[0m'
    BOLD = '\033[1m'
    UNDERLINE = '\033[4m'

def print_banner():
    banner = f"""
{TermColors.BOLD}{TermColors.CYAN}====================================================
  ____                                _____ _               
 / ___|  ___  ___ _   _ _ __ ___     |  ___| | _____      __
 \___ \ / _ \/ __| | | | '__/ _ \ ___| |_  | |/ _ \ \ /\ / /
  ___) |  __/ (__| |_| | | |  __/|___|  _| | | (_) \ V  V / 
 |____/ \___|\___|\__,_|_|  \___|    |_|   |_|\___/ \_/\_/  
                                                            
      PipelineShield Automated DevSecOps Gate v0.1.0
===================================================={TermColors.ENDC}
"""
    print(banner)

def upload_report(report_json_path, server_url):
    """Upload the scanned JSON report to the FastAPI dashboard server."""
    if not server_url.endswith("/"):
        server_url += "/"
    upload_api_url = f"{server_url}api/reports"
    
    logging.info(f"API: Uploading report to {upload_api_url}...")
    try:
        with open(report_json_path, "r", encoding="utf-8") as f:
            report_data = json.load(f)
            
        response = requests.post(upload_api_url, json=report_data, timeout=10)
        
        if response.status_code in [200, 201]:
            logging.info(f"API: Report successfully uploaded to dashboard. (ID: {response.json().get('id')})")
        else:
            logging.error(f"API: Failed to upload report. Server responded with: {response.status_code} - {response.text}")
    except Exception as e:
        logging.error(f"API: Connection error while uploading report to {upload_api_url} ({e})")

def main():
    print_banner()
    
    parser = argparse.ArgumentParser(description="SecureFlow - Automated security check and gate block.")
    parser.add_argument("-p", "--path", default=".", help="Target directory to scan (default: current directory)")
    parser.add_argument("-c", "--config", help="Path to secureflow.yaml config file")
    parser.add_argument("-u", "--upload", help="FastAPI dashboard server URL to upload results (e.g. http://localhost:8000)")
    parser.add_argument("--exclude", help="Comma-separated directories to exclude from SAST and secrets scanning")
    
    args = parser.parse_args()
    
    target_path = args.path
    if not os.path.exists(target_path):
        print(f"{TermColors.FAIL}Error: Target path '{target_path}' does not exist.{TermColors.ENDC}")
        sys.exit(1)
        
    # Load configs
    config = load_config(args.config)
    gate_policy = config.get("gate", {})
    scanner_policy = config.get("scanners", {})
    
    # Excludes handling
    exclude_paths = scanner_policy.get("sast", {}).get("exclude_paths", [])
    if args.exclude:
        user_excludes = [x.strip() for x in args.exclude.split(",")]
        exclude_paths.extend(user_excludes)
    
    findings = []
    
    # 1. Run SAST Scanner
    if scanner_policy.get("sast", {}).get("enabled", True):
        print(f"\n{TermColors.BOLD}{TermColors.BLUE}[1/4] Running Static Application Security Testing (SAST)...{TermColors.ENDC}")
        sast_findings = run_sast_scan(target_path, exclude_paths)
        findings.extend(sast_findings)
        print(f"      Found {len(sast_findings)} SAST vulnerability findings.")
        
    # 2. Run Dependency Scanner
    if scanner_policy.get("dependency", {}).get("enabled", True):
        print(f"\n{TermColors.BOLD}{TermColors.BLUE}[2/4] Running Dependency Security Scan...{TermColors.ENDC}")
        dep_findings = run_dependency_scan(target_path, exclude_paths)
        findings.extend(dep_findings)
        print(f"      Found {len(dep_findings)} dependency vulnerability findings.")
        
    # 3. Run Secrets Scanner
    if scanner_policy.get("secrets", {}).get("enabled", True):
        print(f"\n{TermColors.BOLD}{TermColors.BLUE}[3/4] Running Hardcoded Secrets Scan...{TermColors.ENDC}")
        secret_findings = run_secrets_scan(target_path, exclude_paths)
        findings.extend(secret_findings)
        print(f"      Found {len(secret_findings)} secret vulnerability findings.")
        
    # 4. Run Container Scanner
    if scanner_policy.get("container", {}).get("enabled", True):
        print(f"\n{TermColors.BOLD}{TermColors.BLUE}[4/4] Running Container Security Scan (Dockerfile)...{TermColors.ENDC}")
        container_findings = run_container_scan(target_path, exclude_paths)
        findings.extend(container_findings)
        print(f"      Found {len(container_findings)} container vulnerability findings.")
        
    # Evaluate Quality Gate
    result = evaluate_gate(findings, gate_policy)
    
    # Generate report files
    json_path, html_path = generate_report(findings, result, target_path)
    
    # Optional upload
    if args.upload:
        upload_report(json_path, args.upload)
        
    # Print Scan Summary
    print(f"\n{TermColors.BOLD}{TermColors.CYAN}================== SCAN REPORT SUMMARY =================={TermColors.ENDC}")
    print(f"Target Directory : {os.path.abspath(target_path)}")
    print(f"Total Findings   : {len(findings)}")
    print(f"  - Critical     : {result['counts']['Critical']}")
    print(f"  - High         : {result['counts']['High']}")
    print(f"  - Medium       : {result['counts']['Medium']}")
    print(f"  - Low          : {result['counts']['Low']}")
    print(f"Security Score   : {TermColors.BOLD}{result['score']}/100{TermColors.ENDC}")
    print(f"Gate Verdict     : " + (f"{TermColors.BOLD}{TermColors.GREEN}PASSED (ALLOWED){TermColors.ENDC}" if result["passed"] else f"{TermColors.BOLD}{TermColors.FAIL}FAILED (BLOCKED){TermColors.ENDC}"))
    
    if not result["passed"]:
        print(f"\n{TermColors.BOLD}{TermColors.FAIL}Gate Denials Reasons:{TermColors.ENDC}")
        for r in result["reasons"]:
            print(f"  - {TermColors.WARNING}{r}{TermColors.ENDC}")
            
    print(f"\nLocal JSON Report: {json_path}")
    print(f"Local HTML Dashboard: {html_path}")
    print(f"{TermColors.BOLD}{TermColors.CYAN}========================================================={TermColors.ENDC}")
    
    if result["passed"]:
        sys.exit(0)
    else:
        sys.exit(1)

if __name__ == "__main__":
    main()
