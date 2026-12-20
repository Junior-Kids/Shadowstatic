import json, os, re
DB_PATH = os.path.join(os.path.dirname(__file__), "..", "database", "signatures.json")

# Per-category score caps, so broad multi-purpose tools don't stack unbounded score.
# Ransomware/wiper get the highest cap: their composite rules match specific destructive chains.
CATEGORY_CAP = {
    "ransomware_behavior": 100,
    "destructive_wiper": 100,
    "webshell": 55,
    "reverse_shell": 50,
    "clipboard_hijacker": 45,
    "dropper": 40,
    "credential_stealer": 40,
    "miner": 40,
    "c2_exfiltration": 35,
    "persistence": 25,
    "defense_evasion": 25,
}
DEFAULT_CATEGORY_CAP = 35

# Full-chain composite rules (very low false-positive rate) that force CRITICAL regardless of score.
# WP-001 (file walk + mass delete) is treated like ransomware.
AUTO_CRITICAL_RULE_IDS = {"RW-003", "RW-001", "WP-001"}

def load_db():
    if not os.path.exists(DB_PATH):
        return {}
    try:
        with open(DB_PATH, "r", encoding="utf-8") as f: return json.load(f)
    except: return {}

def scan_database(text, hashes):
    db = load_db()
    results = {"hash_matches": [], "rule_matches": []}
    score = 0
    force_critical = False
    force_reason = None

    # 1. Hashes: an exact corpus match is the strongest signal and forces CRITICAL.
    if "hashes" in db and "entries" in db["hashes"]:
        for entry in db["hashes"]["entries"]:
            if entry.get("sha256") == hashes.get("sha256"):
                results["hash_matches"].append(entry)
                score += 100
                force_critical = True
                force_reason = f"Exact hash match: {entry.get('family', 'known malware')}"

    # 2. Pre-compute Indicators
    indicator_results = {}
    if "indicators" in db:
        for ind_name, ind_data in db["indicators"].items():
            if ind_data.get("regex", False):
                if re.search(ind_data["pattern"], text, re.IGNORECASE):
                    indicator_results[ind_name] = True
            else:
                if ind_data["pattern"] in text:
                    indicator_results[ind_name] = True

    # 3. Evaluate Rules
    category_raw_totals = {}
    if "rules" in db:
        for rule in db["rules"]:
            rule_type = rule.get("type")
            matched = False
            
            if rule_type == "string":
                pattern = rule.get("pattern")
                if pattern:
                    if rule.get("regex", False):
                        if re.search(pattern, text, re.IGNORECASE): matched = True
                    else:
                        if pattern in text: matched = True
                            
            elif rule_type == "indicator":
                pattern = rule.get("pattern")
                if indicator_results.get(pattern, False): matched = True
                    
            elif rule_type == "composite":
                match_cond = rule.get("match", {})
                all_of = match_cond.get("all_of", [])
                any_of = match_cond.get("any_of", [])
                
                all_match = all(indicator_results.get(x, False) for x in all_of) if all_of else True
                any_match = any(indicator_results.get(x, False) for x in any_of) if any_of else True
                
                if all_match and any_match: matched = True
                    
            if matched:
                rule_id = rule.get("id")
                category = rule.get("category", "uncategorized")
                weight = rule.get("weight", 0)
                results["rule_matches"].append({
                    "id": rule_id,
                    "name": rule.get("name"),
                    "category": category,
                    "weight": weight
                })
                category_raw_totals[category] = category_raw_totals.get(category, 0) + weight

                if rule_id in AUTO_CRITICAL_RULE_IDS:
                    force_critical = True
                    force_reason = force_reason or f"Core behavior rule matched: {rule.get('name')}"

    # Apply per-category caps, then sum.
    for category, raw_total in category_raw_totals.items():
        cap = CATEGORY_CAP.get(category, DEFAULT_CATEGORY_CAP)
        score += min(raw_total, cap)

    return {
        "results": results,
        "score": round(score, 1),
        "category_breakdown": {c: min(t, CATEGORY_CAP.get(c, DEFAULT_CATEGORY_CAP)) for c, t in category_raw_totals.items()},
        "force_critical": force_critical,
        "force_reason": force_reason,
    }
