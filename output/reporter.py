from output.colors import C

def print_file_info(info):
    h = info["hashes"]
    print(f"""
==================================================
{C.BOLD}[+] FILE INFORMATION{C.END}

[+] File Name                 : {info['name']}
[+] File Size                 : {info['size']:,} bytes
[+] File Lines                : {info['lines']:,}
[+] MD5                       : {h['md5']}
[+] SHA-1                     : {h['sha1']}
[+] SHA-256                   : {h['sha256']}

[+] File Type                 : {info['type']}
[+] Magic Bytes               : {info['magic']}
[+] Entropy                   : {info['entropy']:.2f} / 8.00""")

def print_obfuscation(data):
    print(f"\n==================================================\n{C.BOLD}[+] OBFUSCATION TECHNIQUES{C.END}\n")
    if not data["detections"]:
        print(f"{C.OK}[+] No obfuscation detected.{C.END}")
        return
    for d in data["detections"]:
        print(f"[+] {d['name']:<25} : {C.WARN}DETECTED (x{d['count']}){C.END}")

def print_deobfuscation(decoded_data):
    print(f"\n==================================================\n{C.BOLD}[+] AUTO-DEOBFUSCATION RESULTS{C.END}\n")
    total = sum(len(v) for v in decoded_data.values())
    if total == 0:
        print(f"{C.OK}[+] No encoded payloads found.{C.END}")
        return
    for category, payloads in decoded_data.items():
        if payloads:
            print(f"[+] {category.upper()} Decoded ({len(payloads)} payloads)")
            for p in payloads[:2]:
                snippet = p.replace('\n', ' ')[:80]
                print(f"    -> {C.INFO}{snippet}...{C.END}")

def print_behavior(data, pattern):
    print(f"\n==================================================\n{C.BOLD}[+] HEURISTIC BEHAVIOR{C.END}\n")
    if not data["detections"]:
        print(f"{C.OK}[+] No malicious behavior detected.{C.END}")
        return
    for d in data["detections"]:
        print(f"[+] {d['name']:<25} : {C.FAIL}DETECTED (x{d['count']}){C.END}")
    if pattern:
        print(f"\n[!] Execution Pattern         :\n    {pattern}")
    breakdown = data.get("category_breakdown")
    if breakdown:
        print(f"\n{C.BOLD}[+] Category Score (after per-category cap):{C.END}")
        for cat, val in breakdown.items():
            print(f"    -> {cat:<22} : {val} pts")

def print_db_matches(db_data):
    print(f"\n==================================================\n{C.BOLD}[+] DATABASE RULE MATCHES{C.END}\n")
    res = db_data["results"]
    if not res["hash_matches"] and not res["rule_matches"]:
        print(f"{C.OK}[+] No matches found in database.{C.END}")
        return

    if res["hash_matches"]:
        print(f"{C.FAIL}[!] EXACT HASH MATCH DETECTED!{C.END}")
        for h in res["hash_matches"]:
            print(f"    -> {h.get('family', 'Unknown')} ({h.get('category', 'Unknown')})")
    
    if res["rule_matches"]:
        print(f"\n{C.WARN}[!] Rule Signatures Detected:{C.END}")
        for r in res["rule_matches"]:
            print(f"    -> [{r['id']}] {r['name']} (+{r['weight']} pts, kategori: {r['category']})")

    breakdown = db_data.get("category_breakdown")
    if breakdown:
        print(f"\n{C.BOLD}[+] Category Score (after per-category cap):{C.END}")
        for cat, val in breakdown.items():
            print(f"    -> {cat:<22} : {val} pts")

    if db_data.get("force_critical"):
        print(f"\n{C.FAIL}[!] AUTO-CRITICAL OVERRIDE: {db_data.get('force_reason')}{C.END}")

def print_iocs(iocs, verbose=False, show_top=8):
    print(f"\n==================================================\n{C.BOLD}[+] INDICATORS OF COMPROMISE{C.END}\n")
    if not iocs:
        print(f"{C.OK}[+] No IOCs found.{C.END}")
        return
    total_unique = sum(len(v) for k, v in iocs.items() if not k.endswith("(info)"))
    print(f"{C.BOLD}[+] Total unique indicators : {total_unique}{C.END}\n")
    for ioc_type, values in iocs.items():
        padded = f"{ioc_type:<25}"
        label = f"{C.FAIL}{padded}{C.END}" if ioc_type == "Notable IPv4" else padded
        if ioc_type.endswith("(info)"):
            label = f"{C.INFO}{padded}{C.END}"
        for val in values[:show_top]:
            print(f"[+] {label} : {val}")
        if len(values) > show_top:
            print(f"    ... and {len(values) - show_top} more (total {ioc_type}: {len(values)})")

def print_verdict(status, risk, breakdown, behaviors):
    print(f"\n==================================================\n{C.BOLD}[+] SECURITY ASSESSMENT{C.END}\n")
    names = [b["name"] for b in behaviors["detections"]]
    if "Dynamic Code Evaluation" in names:
        print(f"[!] Code Execution capability : {C.FAIL}POTENTIAL{C.END}")
    if "Reverse Shell Pattern" in names:
        print(f"[!] Network Backdoor pattern  : {C.FAIL}POTENTIAL{C.END}")
    print(f"[!] Payload Behavior          : {C.WARN}NOT VERIFIED DYNAMICALLY{C.END}")

    print(f"\n==================================================\n{C.BOLD}[!] RISK INDICATORS & SCORING{C.END}\n")
    print(f"\n{C.BOLD}SCORE BREAKDOWN:{C.END}")
    print(f"    Heuristic Behavior : {breakdown['beh']}")
    print(f"    Rule Engine Match  : {breakdown['db']}")
    print(f"    ----------------------------")
    print(f"    Total Risk Score   : {C.FAIL}{breakdown['total']}{C.END}   (0-100 scale: {breakdown.get('normalized', min(100, round(breakdown['total'])))})")
    print(f"\n[!] Risk Level        : {C.FAIL}{risk} (score {breakdown['total']}){C.END}")

    is_critical = (risk == "CRITICAL")
    print(f"""
==================================================
{C.BOLD}[+] FINAL VERDICT{C.END}

STATUS : {C.FAIL if is_critical else C.WARN}{status}{C.END}
ANALYSIS : STATIC + RULE ENGINE
EXECUTION : NOT PERFORMED
==================================================""")

def _sev(score):
    return C.FAIL if score >= 8 else (C.WARN if score >= 3 else C.INFO)


def print_apk_report(apk):
    print(f"\n==================================================\n{C.BOLD}[+] ANDROID APK ANALYSIS{C.END}\n")
    for n in apk.get("notes", []):
        print(f"{C.WARN}[!] {n}{C.END}")
    mf = apk.get("manifest") or {}
    ct = apk.get("contents") or {}
    print(f"[+] Package                   : {apk.get('package') or '-'}")
    if mf.get("app_label"):
        print(f"[+] App label                 : {mf['app_label']}")
    print(f"[+] Version                   : {mf.get('version_name') or '-'} (code {mf.get('version_code') or '-'})")
    print(f"[+] SDK (min / target)        : {mf.get('min_sdk') or '-'} / {mf.get('target_sdk') or '-'}")
    if mf.get("debuggable"):
        print(f"[!] Debuggable build          : {C.WARN}YES{C.END}")
    if apk["tags"]:
        print(f"[+] Tags                      : {C.INFO}{', '.join(apk['tags'])}{C.END}")
    for f in apk["families"]:
        print(f"[!] Family                    : {C.FAIL}{f['label']}{C.END} ({f['kind'].upper()}, {f['matched']} patterns matched)")

    # --- Signing ---
    sg = apk["signing"]
    print(f"\n{C.BOLD}[+] Signing Certificate{C.END}  (scheme: {', '.join(sg['schemes']) or 'NONE'})")
    if not sg["certificates"]:
        print(f"    {C.WARN}[!] No readable certificate{C.END}")
    for c in sg["certificates"]:
        print(f"    Subject    : {c['subject']}")
        print(f"    Issuer     : {c['issuer']}{'  (self-signed)' if c['self_signed'] else ''}")
        print(f"    Validity   : {c['not_before']}  ->  {c['not_after']}")
        print(f"    Algorithm  : {c['sig_algo']}")
        print(f"    SHA-256    : {c['sha256']}")
    trust_txt = {"match": f"{C.OK}MATCHES trusted cert{C.END}",
                 "mismatch": f"{C.FAIL}DIFFERS from trusted cert (likely mod/repack){C.END}",
                 "unsigned": f"{C.WARN}known package but APK has no cert{C.END}"}.get(sg["trust"])
    if trust_txt:
        print(f"    Local check: {trust_txt}")
    else:
        print(f"    Local check: package not in trusted list (use --trust-cert with the official APK)")
    for e in sg["errors"]:
        print(f"    {C.WARN}[!] {e}{C.END}")

    # --- Permissions ---
    print(f"\n{C.BOLD}[+] Dangerous Permissions ({len(apk['permissions'])} of {len(apk['all_permissions'])} total){C.END}")
    for g, perms in apk.get("permission_groups", {}).items():
        print(f"    {C.INFO}{g}{C.END}")
        for p in perms:
            src = apk["components"]["bound_permissions"].get(p)
            print(f"      [!] {C.WARN}{p}{C.END}" + (f"  <- declared on component {src.rsplit('.', 1)[-1]}" if src else ""))
    for c in apk["combos"]:
        print(f"    [!!] {C.FAIL}{c['name']}{C.END} (+{c['score']})")

    # --- Components ---
    comp = apk["components"]
    print(f"\n{C.BOLD}[+] Components{C.END}  " + (" | ".join(f"{k}: {len(mf.get(k, []))}" for k in ("activities", "services", "receivers", "providers")) if mf else "-"))
    for lbl, items in (("Auto-start (BOOT)", comp["boot_receivers"]), ("Incoming SMS", comp["sms_receivers"])):
        for it in items[:5]:
            print(f"    [!] {C.WARN}{lbl:<18}{C.END} {it}")
    if comp["exported"]:
        print(f"    [i] Exported without permission: {len(comp['exported'])} (e.g. {comp['exported'][0]})")

    # --- Contents ---
    if ct:
        cn = ct["counts"]
        print(f"\n{C.BOLD}[+] APK Contents{C.END}  {ct['total_entries']} entries, {ct['total_uncompressed']:,} bytes")
        print(f"    DEX: {cn['dex']} | Native: {cn['native']} ({', '.join(ct['abis']) or '-'}) | Assets: {cn['assets']} | Res: {cn['resources']}")
        for f in ct["findings"]:
            print(f"    [!] {_sev(f['score'])}{f['name']}{C.END}  ->  {f['detail']}")

    # --- Behaviors / IOC rules ---
    print(f"\n{C.BOLD}[+] Suspicious Behaviors ({len(apk['behaviors'])}){C.END}")
    for b in apk["behaviors"]:
        print(f"    [!] {C.FAIL}{b['name']}{C.END} (+{b['score']})")
    if apk["ioc_hits"]:
        print(f"\n{C.BOLD}[+] IOC Patterns{C.END}")
        for h in apk["ioc_hits"]:
            print(f"    [!] {C.FAIL}{h['name']}{C.END} (+{h['score']})  e.g. {h['sample']}")

    # --- Score ---
    sb = apk["score_breakdown"]
    print(f"\n{C.BOLD}[+] APK score:{C.END} " + " | ".join(f"{k} {v}" for k, v in sb.items() if v) + f" = {apk['score']}")
    if apk["reasons"]:
        print(f"{C.BOLD}[+] Score reasons (top 8):{C.END}")
        for rs in apk["reasons"][:8]:
            print(f"    {_sev(rs['points'])}+{rs['points']:<3}{C.END} [{rs['category']}] {rs['text']}")

def print_engines(engines, summary):
    print(f"\n==================================================\n{C.BOLD}[+] DETECTION (ShadowStatic local engines){C.END}\n")
    color = C.FAIL if summary["detected"] else C.OK
    print(f"[+] Detection ratio           : {color}{summary['detected']}/{summary['total']}{C.END}\n")
    for e in engines:
        if e["detected"]:
            print(f"    {C.FAIL}[!]{C.END} {e['engine']:<22} {C.FAIL}{e['result']}{C.END}")
        else:
            print(f"    {C.OK}[ok]{C.END} {e['engine']:<21} {C.OK}Undetected{C.END}")

def print_summary_table(rows):
    """rows: list of dict(name, kind, risk, score, det, total)"""
    colors = {"LOW": C.OK, "MEDIUM": C.WARN, "HIGH": C.FAIL, "CRITICAL": C.FAIL}
    print(f"\n{C.BOLD}{'FILE':<38} {'TYPE':<7} {'RISK':<9} {'SCORE':>6}  ENGINES{C.END}")
    print("-" * 74)
    for r in rows:
        name = r["name"] if len(r["name"]) <= 37 else r["name"][:34] + "..."
        col = colors.get(r["risk"], "")
        print(f"{name:<38} {r['kind']:<7} {col}{r['risk']:<9}{C.END} {r['score']:>6}  {r['det']}/{r['total']}")
