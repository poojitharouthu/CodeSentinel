WEIGHTS = {"CRITICAL": 15, "HIGH": 8, "MEDIUM": 3, "LOW": 1, "INFO": 0}
CONFIDENCE = {"HIGH": 1.0, "MEDIUM": 0.75, "LOW": 0.5}


def calculate_score(findings):
    """100 = clean. Each finding subtracts weight x confidence."""
    penalty = sum(WEIGHTS.get(f["severity"], 0) * CONFIDENCE.get(f["confidence"], 0.75) for f in findings)
    return max(0, round(100 - penalty))


def grade(score):
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "F"