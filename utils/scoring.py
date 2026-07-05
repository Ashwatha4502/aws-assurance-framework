"""
Compute overall security score and letter grade from findings
"""

def compute_score(findings):
    if not findings:
        return {"grade": "N/A", "pct": 0, "total": 0, "passed": 0}

    weights = {"CRITICAL": 10, "HIGH": 5, "MEDIUM": 2, "LOW": 1, "PASS": 0}
    total = len(findings)
    passed = sum(1 for f in findings if f["severity"] == "PASS")

    # Penalty-based scoring
    max_penalty = sum(weights[f["severity"]] for f in findings)
    actual_penalty = sum(weights[f["severity"]] for f in findings if f["severity"] != "PASS")

    if max_penalty == 0:
        pct = 100
    else:
        pct = max(0, int(100 - (actual_penalty / max_penalty) * 100))

    if pct >= 90:
        grade = "A"
    elif pct >= 80:
        grade = "B"
    elif pct >= 65:
        grade = "C"
    elif pct >= 50:
        grade = "D"
    else:
        grade = "F"

    return {"grade": grade, "pct": pct, "total": total, "passed": passed}
