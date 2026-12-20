"""VirusTotal-style engine list. Each engine is a local ShadowStatic detection layer, not a third-party AV."""

def _add(engines, name, detected, label=""):
    engines.append({
        "engine": name,
        "detected": bool(detected),
        "result": label if detected else "Undetected",
    })

def build_engines(result):
    engines = []
    db = result["db"]["results"]
    hm, rm = db["hash_matches"], db["rule_matches"]
    _add(engines, "Local Hash DB", hm, f"Hash.{hm[0].get('family', 'Known')}" if hm else "")
    top = max(rm, key=lambda r: r["weight"]) if rm else None
    _add(engines, "Signature Rules", rm, f"Rule.{top['category']}/{top['name']}" if top else "")

    iocs = result["iocs"]
    notable = iocs.get("Notable IPv4")

    if result["kind"] == "apk":
        apk = result["apk"]
        sb = apk["score_breakdown"]
        perm_total = sb["permissions"] + sb["combos"]
        combo = apk["combos"][0]["name"] if apk["combos"] else "Dangerous permissions"
        _add(engines, "Permission Analyzer", perm_total >= 20, f"Perm.{combo}")
        _add(engines, "API Behavior", sb["behaviors"] >= 20,
             "Behavior." + "+".join(b["name"].replace(" ", "") for b in apk["behaviors"][:2]))
        _add(engines, "PUA / Riskware", apk["families"],
             apk["families"][0]["label"] if apk["families"] else "")
        _add(engines, "Obfuscation", "obfuscated" in apk["tags"],
             f"Obfuscated ({apk['obfuscation']['ratio']:.0%} short names)")
        sg = apk["signing"]
        bad = [f for f in sg["flags"] if f in ("debug-signed", "signature-mismatch", "unsigned")]
        _add(engines, "Certificate Analyzer", bad, "Cert." + "+".join(bad) if bad else "")
        comp = apk["components"]
        c_hits = [k for k, v in (("BootStart", comp["boot_receivers"]), ("SmsReceiver", comp["sms_receivers"]),
                                 ("BoundControl", comp["bound_permissions"])) if v]
        _add(engines, "Manifest Components", comp["score"] >= 6 or "BoundControl" in c_hits,
             "Manifest." + "+".join(c_hits) if c_hits else "")
        payload = [f for f in (apk["contents"] or {}).get("findings", [])
                   if f["kind"] in ("embedded-apk", "embedded-dex", "embedded-elf", "disguised")]
        _add(engines, "Embedded Payload", payload, f"Payload.{payload[0]['kind']}" if payload else "")
    else:
        beh, obf = result["beh"], result["obf"]
        top_cat = max(beh["category_breakdown"], key=beh["category_breakdown"].get) if beh.get("category_breakdown") else "generic"
        _add(engines, "Heuristic Behavior", beh["score"] >= 30, f"Heur.{top_cat}")
        _add(engines, "Obfuscation", obf["score"] >= 12, f"Obf.{obf['detections'][0]['name'].replace(' ', '')}" if obf["detections"] else "")
        info = result["info"]
        _add(engines, "Entropy / Packer", info["entropy"] > 7.2 and info["size"] > 2000,
             f"Packed.HighEntropy ({info['entropy']:.2f})")

    ioc_hits = (result.get("apk") or {}).get("ioc_hits", []) if result["kind"] == "apk" else []
    label = f"IOC.{notable[0]}" if notable else (f"IOC.{ioc_hits[0]['name']}" if ioc_hits else "")
    _add(engines, "IOC Analyzer", notable or ioc_hits, label)
    return engines

def summarize(engines):
    return {"detected": sum(e["detected"] for e in engines), "total": len(engines)}
