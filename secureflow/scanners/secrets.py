import os
import re
import math
import logging

# Standard high-value regexes
DEFAULT_PATTERNS = [
    {
        "name": "AWS Access Key ID",
        "regex": r"\b(AKIA|ASCA|ABIA|ACCA)[0-9A-Z]{16}\b",
        "severity": "Critical"
    },
    {
        "name": "AWS Secret Access Key",
        "regex": r"\b[0-9a-zA-Z+/]{40}\b",
        "severity": "Critical",
        "context_trigger": r"aws|secret|key|s3"  # must be in proximity or variable name
    },
    {
        "name": "Slack Webhook URL",
        "regex": r"https://hooks\.slack\.com/services/[T][A-Z0-9_]{8}/[B][A-Z0-9_]{8}/[a-zA-Z0-9_]{24}",
        "severity": "High"
    },
    {
        "name": "Private Key",
        "regex": r"-----BEGIN [A-Z ]+ PRIVATE KEY-----",
        "severity": "Critical"
    },
    {
        "name": "Generic Secret/Key Assignment",
        "regex": r"\b(api_?key|secret|password|passwd|pwd|token|credential|db_?pass|auth_?token)\b\s*[:=]\s*['\"]([^'\"]{8,})['\"]",
        "severity": "High",
        "entropy_check": True
    }
]

def calculate_entropy(s):
    """Calculate the Shannon Entropy of a string to identify randomness (API keys)."""
    if not s:
        return 0
    entropy = 0
    # Length of string
    length = len(s)
    # Count frequencies of characters
    for x in set(s):
        p_x = s.count(x) / length
        entropy += - p_x * math.log2(p_x)
    return entropy

def is_binary(filepath):
    """Determine if a file is binary."""
    try:
        with open(filepath, 'tr', encoding='utf-8') as check_file:
            check_file.read(512)
            return False
    except UnicodeDecodeError:
        return True

def run_secrets_scan(target_dir, exclude_paths=None, entropy_threshold=3.8):
    if exclude_paths is None:
        exclude_paths = []
        
    findings = []
    
    for root, dirs, files in os.walk(target_dir):
        # Prune excluded directories
        dirs[:] = [d for d in dirs if d not in exclude_paths and not d.startswith(".")]
        
        for file in files:
            filepath = os.path.join(root, file)
            rel_filepath = os.path.relpath(filepath, target_dir)
            
            # Skip excluded files
            if any(ex in rel_filepath for ex in exclude_paths):
                continue
                
            if is_binary(filepath):
                continue
                
            try:
                with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                    for line_num, line in enumerate(f, 1):
                        for pattern in DEFAULT_PATTERNS:
                            matches = re.finditer(pattern["regex"], line, re.IGNORECASE)
                            for match in matches:
                                # Context verification for general regexes (e.g. AWS Secret)
                                if pattern.get("context_trigger"):
                                    # Ensure context trigger is present in the line (e.g. "aws" or "secret")
                                    if not re.search(pattern["context_trigger"], line, re.IGNORECASE):
                                        continue
                                
                                # Entropy check for generic assignments
                                if pattern.get("entropy_check"):
                                    # The second group is the raw secret string
                                    secret_val = match.group(2)
                                    entropy = calculate_entropy(secret_val)
                                    # Filter out false positives (e.g., standard words/short strings)
                                    if entropy < entropy_threshold or len(secret_val) < 8:
                                        continue
                                    
                                    # Hide part of the secret in the output for security
                                    masked_secret = secret_val[:3] + "..." + secret_val[-3:] if len(secret_val) > 6 else "******"
                                    findings.append({
                                        "scanner": "secrets",
                                        "file": rel_filepath,
                                        "line": line_num,
                                        "severity": pattern["severity"],
                                        "type": f"Hardcoded {pattern['name']}",
                                        "description": f"Detected a potential hardcoded secret '{match.group(1)}' with value '{masked_secret}' (Entropy: {entropy:.2f}).",
                                        "snippet": line.strip()
                                    })
                                else:
                                    # Exact match scanners (AWS, Slack, etc.)
                                    full_match = match.group(0)
                                    masked_secret = full_match[:4] + "..." + full_match[-4:] if len(full_match) > 8 else "******"
                                    findings.append({
                                        "scanner": "secrets",
                                        "file": rel_filepath,
                                        "line": line_num,
                                        "severity": pattern["severity"],
                                        "type": f"Hardcoded {pattern['name']}",
                                        "description": f"Detected a clear hardcoded {pattern['name']} pattern: {masked_secret}",
                                        "snippet": line.strip()
                                    })
            except Exception as e:
                logging.error(f"Secret Scan: Failed to read {filepath}: {e}")
                
    # Post-filtering exclusions to ensure correctness across platforms and ignore report files
    normalized_excludes = [ex.replace("\\", "/") for ex in exclude_paths]
    filtered = []
    for f in findings:
        normalized_file = f["file"].replace("\\", "/")
        # Always ignore report.json and report.html
        if f["file"] in ["report.json", "report.html"]:
            continue
        if not any(ex in normalized_file for ex in normalized_excludes):
            filtered.append(f)
    findings = filtered

    return findings
