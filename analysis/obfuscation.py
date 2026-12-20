import re
from rules.signatures import OBFUSCATION_RULES
def scan_obfuscation(text):
    results, total_score = [], 0
    for name, rule in OBFUSCATION_RULES.items():
        matches = len(re.findall(rule["pattern"], text, re.IGNORECASE))
        if matches > 0:
            results.append({"name": name, "count": matches})
            total_score += matches * rule["weight"]
    return {"detections": results, "score": total_score}
