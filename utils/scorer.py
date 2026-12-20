def get_risk_level(score, force_critical=False, force_reason=None, pua_label=None):
    """
    force_critical: exact hash match or composite ransomware/webshell rule; overrides the score.
    pua_label: PUA/riskware family with no strong malware signal -> RISKWARE, not MALICIOUS.
    """
    if force_critical:
        label = "CRITICAL RISK (Confirmed)" if not force_reason else f"CRITICAL RISK ({force_reason})"
        return label, "CRITICAL"

    if pua_label and score < 80:
        return f"RISKWARE / PUA ({pua_label})", "MEDIUM"

    if score < 30:
        return "CLEAN / LOW", "LOW"
    elif score < 50:
        return "SUSPICIOUS", "MEDIUM"
    elif score < 80:
        return "MALICIOUS", "HIGH"
    else:
        return "CRITICAL RISK", "CRITICAL"
