import re
from rules.signatures import BEHAVIOR_RULES

# Diminishing returns per rule: first 2 matches count fully, later ones at half.
FULL_WEIGHT_MATCHES = 2
DIMINISHED_FACTOR = 0.5
MAX_MATCH_CONTRIBUTIONS = 5  # further matches ignored

# Per-category score caps, so multi-purpose tools touching many categories don't stack unbounded score.
BEHAVIOR_CATEGORY_CAP = {
    "code_execution": 20,
    "network_backdoor": 25,
    "credential_access": 15,
    "persistence": 15,
    "defense_evasion": 15,
    "file_write": 12,
    "network": 15,
}
BEHAVIOR_DEFAULT_CATEGORY_CAP = 12

def _scaled_contribution(matches, weight):
    counted = min(matches, MAX_MATCH_CONTRIBUTIONS)
    full = min(counted, FULL_WEIGHT_MATCHES)
    extra = max(0, counted - FULL_WEIGHT_MATCHES)
    return (full * weight) + (extra * weight * DIMINISHED_FACTOR)

def scan_behavior(text, decoded_payloads):
    results = []
    category_raw_totals = {}
    combined_text = text
    for category, payloads in decoded_payloads.items():
        for p in payloads: combined_text += "\n" + p

    for name, rule in BEHAVIOR_RULES.items():
        matches = len(re.findall(rule["pattern"], combined_text, re.IGNORECASE))
        if matches > 0:
            contribution = _scaled_contribution(matches, rule["weight"])
            cat = rule.get("category", "uncategorized")
            results.append({"name": name, "count": matches, "score": round(contribution, 1), "category": cat})
            category_raw_totals[cat] = category_raw_totals.get(cat, 0) + contribution

    total_score = 0
    category_breakdown = {}
    for cat, raw in category_raw_totals.items():
        cap = BEHAVIOR_CATEGORY_CAP.get(cat, BEHAVIOR_DEFAULT_CATEGORY_CAP)
        capped = min(raw, cap)
        category_breakdown[cat] = round(capped, 1)
        total_score += capped

    return {
        "detections": results,
        "score": round(total_score, 1),
        "category_breakdown": category_breakdown,
    }

def detect_execution_pattern(text, detected_names):
    if "Dynamic Code Evaluation" not in detected_names: return None
    eval_pos, decode_pos, write_pos = text.find("eval"), text.find("b64decode"), text.find("open")
    if decode_pos != -1 and write_pos != -1 and eval_pos != -1:
        if decode_pos < write_pos < eval_pos: return "Decode -> Write -> Include/Eval"
    elif decode_pos != -1 and eval_pos != -1:
        if decode_pos < eval_pos: return "Decode -> Eval"
    return None
