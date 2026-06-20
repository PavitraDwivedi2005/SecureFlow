import logging

def evaluate_gate(findings, gate_policy):
    """
    Evaluate findings against gate policies and calculate security score.
    Returns a dict with evaluation results.
    """
    # Count findings by severity
    severity_counts = {
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0
    }
    
    for f in findings:
        sev = f.get("severity", "Low").capitalize()
        if sev in severity_counts:
            severity_counts[sev] += 1
        else:
            severity_counts["Low"] += 1
            
    # Calculate Security Score
    # Start at 100 and deduct points based on severities
    score = 100
    score -= severity_counts["Critical"] * 15
    score -= severity_counts["High"] * 10
    score -= severity_counts["Medium"] * 5
    score -= severity_counts["Low"] * 2
    
    # Cap score at 0
    score = max(0, score)
    
    passed = True
    reasons = []
    
    # Check gate rules
    # 1. Fail on critical
    if gate_policy.get("fail_on_critical", True) and severity_counts["Critical"] > 0:
        passed = False
        reasons.append(f"Blocked: Found {severity_counts['Critical']} CRITICAL security vulnerabilities (policy restricts all critical findings).")
        
    # 2. Fail on high
    if gate_policy.get("fail_on_high", True) and severity_counts["High"] > 0:
        passed = False
        reasons.append(f"Blocked: Found {severity_counts['High']} HIGH security vulnerabilities (policy restricts all high findings).")
        
    # 3. Max medium findings
    max_medium = gate_policy.get("max_medium_findings", 3)
    if severity_counts["Medium"] > max_medium:
        passed = False
        reasons.append(f"Blocked: Found {severity_counts['Medium']} MEDIUM findings, which exceeds the allowed maximum of {max_medium}.")
        
    # 4. Max low findings
    max_low = gate_policy.get("max_low_findings", 10)
    if severity_counts["Low"] > max_low:
        passed = False
        reasons.append(f"Blocked: Found {severity_counts['Low']} LOW findings, which exceeds the allowed maximum of {max_low}.")
        
    # 5. Min security score
    min_score = gate_policy.get("min_security_score", 80)
    if score < min_score:
        passed = False
        reasons.append(f"Blocked: Security Score {score}/100 is below the required minimum of {min_score}/100.")
        
    status = "ALLOWED" if passed else "BLOCKED"
    
    return {
        "passed": passed,
        "status": status,
        "score": score,
        "reasons": reasons,
        "counts": severity_counts
    }
