import os
import ast
import subprocess
import json
import logging

class CustomSASTAnalyzer(ast.NodeVisitor):
    def __init__(self, filepath):
        self.filepath = filepath
        self.findings = []
        self.lines = []
        try:
            with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                self.lines = f.readlines()
        except Exception:
            pass

    def add_finding(self, node, severity, vul_type, desc):
        line_num = node.lineno
        code_snippet = self.lines[line_num - 1].strip() if line_num <= len(self.lines) else ""
        self.findings.append({
            "scanner": "sast",
            "file": self.filepath,
            "line": line_num,
            "severity": severity,
            "type": vul_type,
            "description": desc,
            "snippet": code_snippet
        })

    def visit_Call(self, node):
        # 1. Check for command injection: os.system, subprocess
        if isinstance(node.func, ast.Attribute):
            # Check os.system()
            if isinstance(node.func.value, ast.Name) and node.func.value.id == "os" and node.func.attr == "system":
                self.add_finding(
                    node, 
                    "High", 
                    "Command Injection Risk", 
                    "Use of 'os.system()' is dangerous as it executes commands in a subshell, exposing the app to command injection if user inputs are present."
                )
            
            # Check subprocess calls with shell=True
            elif isinstance(node.func.value, ast.Name) and node.func.value.id == "subprocess":
                if node.func.attr in ["Popen", "call", "run", "check_output", "check_call"]:
                    for keyword in node.keywords:
                        if keyword.arg == "shell" and isinstance(keyword.value, ast.Constant) and keyword.value.value is True:
                            self.add_finding(
                                node, 
                                "High", 
                                "Subprocess Command Injection", 
                                f"Calling 'subprocess.{node.func.attr}()' with shell=True is highly dangerous."
                            )

        # 2. Check for eval and exec
        if isinstance(node.func, ast.Name):
            if node.func.id == "eval":
                self.add_finding(
                    node, 
                    "High", 
                    "Dynamic Code Execution", 
                    "Use of 'eval()' can execute arbitrary code dynamically. Avoid using eval with untrusted input."
                )
            elif node.func.id == "exec":
                self.add_finding(
                    node, 
                    "Critical", 
                    "Dynamic Code Execution", 
                    "Use of 'exec()' executes raw python scripts dynamically, which can lead to remote code execution (RCE)."
                )

        # 3. Check for insecure deserialization: pickle.loads, yaml.load
        if isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name):
                if node.func.value.id == "pickle" and node.func.attr in ["loads", "load"]:
                    self.add_finding(
                        node, 
                        "Critical", 
                        "Insecure Deserialization", 
                        "Deserializing untrusted data with 'pickle' can lead to arbitrary code execution."
                    )
                elif node.func.value.id == "yaml" and node.func.attr == "load":
                    # Check if Loader is SafeLoader or similar
                    has_safe_loader = False
                    for arg in node.args:
                        if isinstance(arg, ast.Attribute) and arg.attr == "SafeLoader":
                            has_safe_loader = True
                    for keyword in node.keywords:
                        if keyword.arg == "Loader" and isinstance(keyword.value, ast.Attribute) and keyword.value.attr == "SafeLoader":
                            has_safe_loader = True
                    
                    if not has_safe_loader:
                        self.add_finding(
                            node, 
                            "High", 
                            "Insecure Deserialization (YAML)", 
                            "Use of 'yaml.load()' without specifying SafeLoader is vulnerable to arbitrary code execution."
                        )

        # 4. Check for weak cryptography: hashlib.md5, hashlib.sha1
        if isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name) and node.func.value.id == "hashlib":
                if node.func.attr in ["md5", "sha1"]:
                    self.add_finding(
                        node, 
                        "Medium", 
                        "Weak Cryptographic Algorithm", 
                        f"Use of insecure hashing algorithm '{node.func.attr}'. Use SHA-256 or stronger."
                    )

        self.generic_visit(node)

def run_sast_scan(target_dir, exclude_paths=None):
    if exclude_paths is None:
        exclude_paths = []
    
    findings = []
    
    # Try running bandit first
    bandit_success = False
    try:
        # Run bandit via subprocess
        cmd = ["bandit", "-r", target_dir, "-f", "json", "-q"]
        # Add exclusion paths if any
        if exclude_paths:
            # Bandit uses -x argument for exclusions (comma-separated list of paths)
            exclusions = ",".join(exclude_paths)
            cmd.extend(["-x", exclusions])
            
        result = subprocess.run(cmd, capture_output=True, text=True, shell=True)
        if result.returncode in [0, 1]:  # Bandit returns 1 if findings are found, 0 if none
            report = json.loads(result.stdout)
            for item in report.get("results", []):
                findings.append({
                    "scanner": "sast",
                    "file": os.path.relpath(item.get("filename"), target_dir),
                    "line": item.get("line_number"),
                    "severity": item.get("issue_severity").capitalize(),
                    "type": item.get("issue_text"),
                    "description": item.get("issue_details"),
                    "snippet": item.get("code", "").strip()
                })
            bandit_success = True
            logging.info("SAST Scan: Bandit ran successfully.")
    except Exception as e:
        logging.warning(f"SAST Scan: Bandit run failed ({e}). Falling back to custom AST scanner.")

    # Fallback/Supplemental Custom AST Scan
    # We always run the custom linter as a fallback or to catch additional OWASP vulnerabilities
    if not bandit_success:
        for root, dirs, files in os.walk(target_dir):
            # Filter directories
            dirs[:] = [d for d in dirs if d not in exclude_paths and not d.startswith(".")]
            
            for file in files:
                if file.endswith(".py"):
                    filepath = os.path.join(root, file)
                    rel_filepath = os.path.relpath(filepath, target_dir)
                    
                    # Skip excluded files
                    if any(ex in rel_filepath for ex in exclude_paths):
                        continue
                        
                    try:
                        with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                            tree = ast.parse(f.read(), filename=filepath)
                        
                        analyzer = CustomSASTAnalyzer(filepath)
                        analyzer.visit(tree)
                        
                        for finding in analyzer.findings:
                            finding["file"] = rel_filepath
                            findings.append(finding)
                    except Exception as e:
                        logging.error(f"Failed to analyze {filepath} via AST: {e}")
                        
    # Post-filtering exclusions to ensure correctness across platforms and scanners
    if exclude_paths:
        normalized_excludes = [ex.replace("\\", "/") for ex in exclude_paths]
        filtered = []
        for f in findings:
            normalized_file = f["file"].replace("\\", "/")
            # Also exclude the report files
            if f["file"] in ["report.json", "report.html"]:
                continue
            if not any(ex in normalized_file for ex in normalized_excludes):
                filtered.append(f)
        findings = filtered

    return findings
