import re
import struct
import zipfile
from urllib.parse import urlparse

from analysis.apk_parser import parse_manifest, AXMLError
from analysis.apk_cert import extract_signing, WEAK_ALGOS
from analysis.apk_contents import inspect_contents
from analysis.ioc import extract_iocs
from core import trusted
from rules.signatures import (
    APK_PERMISSIONS, APK_BEHAVIORS, APK_TAG_PATTERNS, APK_TAG_SCORES,
    APK_PERM_COMBOS, APK_FAMILIES, APK_COMPONENT_PERMS, APK_PERM_GROUPS,
    APK_BOOT_ACTIONS, APK_SMS_ACTIONS, APK_GENERIC_LABELS,
    APK_IOC_RULES, APK_IOC_CAP, APK_MOD_MARKER, APK_HIDDEN_CONTROL,
)

MAX_ENTRY_BYTES = 150 * 1024 * 1024   # zip-bomb / oversized-file guard
PERM_SCORE_CAP = 30

# Hosts present in nearly every APK (XML namespaces, licenses); not IOCs.
BENIGN_URL_HOSTS = {
    "schemas.android.com", "www.w3.org", "www.apache.org", "apache.org",
    "xmlpull.org", "developer.android.com", "ns.adobe.com", "www.example.com",
}
FRAMEWORK_PREFIXES = (
    "Ljava/", "Ljavax/", "Landroid/", "Landroidx/", "Ldalvik/",
    "Lkotlin/", "Lkotlinx/", "Lcom/google/", "Lorg/",
)
_CLASS_RE = re.compile(r"L(?:[A-Za-z0-9_$]+/)*([A-Za-z0-9_$]+);")
_PRINTABLE = re.compile(rb"[ -~]{4,}")


def _perm_short(name):
    return name.rsplit(".", 1)[-1]


def _obfuscation_stats(text):
    total = short = 0
    for m in _CLASS_RE.finditer(text):
        desc = m.group(0)
        if desc.startswith(FRAMEWORK_PREFIXES):
            continue
        total += 1
        if len(m.group(1)) <= 2:
            short += 1
    ratio = (short / total) if total else 0.0
    return {"short_classes": short, "total_classes": total, "ratio": round(ratio, 2)}


def _clean_iocs(text):
    iocs = extract_iocs(text)
    if "URL" in iocs:
        iocs["URL"] = [u for u in iocs["URL"]
                       if (urlparse(u).hostname or "") not in BENIGN_URL_HOSTS]
        if not iocs["URL"]:
            del iocs["URL"]
    return iocs


CERT_SCORES = {"debug-signed": 10, "unsigned": 5, "weak-signature-algo": 2,
               "signature-mismatch": 40, "v1-only-signature": 3}
COMPONENT_SCORES = {"boot-receiver": 3, "sms-receiver": 6, "no-launcher-icon": 3,
                    "generic-app-label": 4}


def _perm_groups(perms):
    groups = {}
    for g, members in APK_PERM_GROUPS.items():
        hit = sorted(p for p in perms if p in members)
        if hit:
            groups[g] = hit
    return groups


def _analyze_components(mf, tags, reasons):
    """Manifest components: auto-start, SMS interception, no launcher icon, exported."""
    info = {"boot_receivers": [], "sms_receivers": [], "exported": [], "bound_permissions": {}}
    score = 0
    for c in mf["components"]:
        acts = set(c["actions"])
        if c["permission"]:
            short = _perm_short(c["permission"])
            if short in APK_COMPONENT_PERMS:
                info["bound_permissions"][short] = c["name"]
        if c["type"] == "receiver" and acts & APK_BOOT_ACTIONS:
            info["boot_receivers"].append(c["name"])
        if c["type"] == "receiver" and acts & APK_SMS_ACTIONS:
            info["sms_receivers"].append(c["name"])
        if c["exported"] is True and not c["permission"] and c["type"] in ("service", "receiver", "provider"):
            info["exported"].append(f"{c['type']}: {c['name']}")
    if info["boot_receivers"]:
        tags.append("starts-on-boot")
        score += COMPONENT_SCORES["boot-receiver"]
        reasons.append((COMPONENT_SCORES["boot-receiver"], "components",
                        f"Auto-start receiver on boot ({info['boot_receivers'][0]})"))
    if info["sms_receivers"]:
        tags.append("listens-sms")
        score += COMPONENT_SCORES["sms-receiver"]
        reasons.append((COMPONENT_SCORES["sms-receiver"], "components",
                        f"Incoming-SMS receiver ({info['sms_receivers'][0]})"))
    other = len(mf["services"]) + len(mf["receivers"])
    if not mf["has_launcher"] and other:
        tags.append("no-launcher-icon")
        score += COMPONENT_SCORES["no-launcher-icon"]
        reasons.append((COMPONENT_SCORES["no-launcher-icon"], "components",
                        "No launcher activity (no app icon in menu)"))
    lbl = (mf.get("app_label") or "").strip().lower()
    if lbl in APK_GENERIC_LABELS:
        tags.append("generic-app-label")
        score += COMPONENT_SCORES["generic-app-label"]
        reasons.append((COMPONENT_SCORES["generic-app-label"], "components",
                        f"Generic app label: '{mf['app_label']}'"))
    info["score"] = score
    return info


def _analyze_cert(package, signing, tags, reasons):
    certs = signing["certificates"]
    fps = [c["sha256"] for c in certs]
    verdicts, score = [], 0

    def hit(key, text):
        nonlocal score
        w = CERT_SCORES[key]
        score += w
        reasons.append((w, "cert", text))
        verdicts.append(key)

    if not certs:
        if signing["schemes"]:
            tags.append("cert-unreadable")
        else:
            tags.append("unsigned")
            hit("unsigned", "APK is unsigned (cannot be installed normally)")
    for c in certs:
        if "CN=Android Debug" in c["subject"]:
            tags.append("debug-signed")
            hit("debug-signed", "Signed with Android DEBUG key (typical of repacks/amateur builds)")
        if c["sig_algo"] in WEAK_ALGOS:
            tags.append("weak-signature-algo")
            hit("weak-signature-algo", f"Weak signature algorithm: {c['sig_algo']}")
    if certs and signing["schemes"] == ["v1"]:
        tags.append("v1-only-signature")
        hit("v1-only-signature", "v1-only signature (legacy scheme, no v2/v3)")

    trust = trusted.check(package, fps) if package else "unknown"
    if trust == "mismatch":
        tags.append("signature-mismatch")
        hit("signature-mismatch",
            "Certificate DIFFERS from the trusted official APK for this package (likely mod/repack)")
    elif trust == "match":
        tags.append("cert-trusted")
    return {"schemes": signing["schemes"], "certificates": certs, "trust": trust,
            "errors": signing["errors"], "score": score, "flags": sorted(set(verdicts))}


def scan_apk(filepath, raw=None):
    r = {
        "valid": False, "manifest": None, "package": None,
        "permissions": [], "all_permissions": [], "permission_groups": {},
        "behaviors": [], "combos": [], "families": [], "tags": [],
        "iocs": {}, "ioc_hits": [], "native_libs": [], "dex_count": 0,
        "obfuscation": {"short_classes": 0, "total_classes": 0, "ratio": 0.0},
        "signing": {"schemes": [], "certificates": [], "trust": "unknown", "errors": [],
                    "score": 0, "flags": []},
        "components": {"boot_receivers": [], "sms_receivers": [], "exported": [],
                       "bound_permissions": {}, "score": 0},
        "contents": None, "reasons": [], "notes": [],
        "score": 0.0,
        "score_breakdown": {"permissions": 0, "behaviors": 0, "combos": 0, "families": 0,
                            "tags": 0, "components": 0, "cert": 0, "contents": 0, "iocs": 0},
    }
    reasons = []
    try:
        apk = zipfile.ZipFile(filepath, "r")
    except zipfile.BadZipFile:
        r["notes"].append("Not a valid APK (corrupt ZIP).")
        return r
    if raw is None:
        with open(filepath, "rb") as fh:
            raw = fh.read()

    with apk:
        r["valid"] = True
        names = apk.namelist()

        # 1. Manifest ---------------------------------------------------
        mf, fallback_text = None, ""
        if "AndroidManifest.xml" in names:
            data = apk.read("AndroidManifest.xml")
            try:
                mf = parse_manifest(data)
            except (AXMLError, struct.error, IndexError, ValueError) as e:
                r["notes"].append(f"Manifest could not be parsed ({e}); falling back to string search.")
                fallback_text = "".join(chr(b) if 32 <= b <= 126 else " " for b in data)
        else:
            r["notes"].append("AndroidManifest.xml missing.")

        if mf:
            r["manifest"] = mf
            r["package"] = mf["package"]
            all_perms = list(mf["permissions"])
        else:
            all_perms = [p for p in APK_PERMISSIONS if p in fallback_text]
        short_perms = {_perm_short(p) for p in all_perms}

        # 1b. Permissions declared on components (Accessibility, DeviceAdmin, ...)
        if mf:
            r["components"] = _analyze_components(mf, r["tags"], reasons)
            for short in r["components"]["bound_permissions"]:
                short_perms.add(short)
                all_perms.append("android.permission." + short)
        r["all_permissions"] = sorted(set(all_perms))
        r["permissions"] = sorted(p for p in APK_PERMISSIONS if p in short_perms)
        r["permission_groups"] = _perm_groups(short_perms)

        # 2. DEX: collect printable strings ---------------------------
        chunks = []
        for n in names:
            if n.endswith(".dex"):
                if apk.getinfo(n).file_size > MAX_ENTRY_BYTES:
                    r["notes"].append(f"{n} too large, skipped.")
                    continue
                r["dex_count"] += 1
                chunks.append(b"\n".join(_PRINTABLE.findall(apk.read(n))))
        text = b"\n".join(chunks).decode("utf-8", errors="ignore")

        # 3. Native lib / ELF ------------------------------------------
        elf = False
        for n in names:
            if n.endswith("/"):
                continue
            if n.startswith("lib/") and n.endswith(".so"):
                r["native_libs"].append(n)
            try:
                with apk.open(n) as fh:
                    if fh.read(4) == b"\x7fELF":
                        elf = True
            except Exception:
                pass
        if elf or r["native_libs"]:
            r["tags"].append("contains-elf")

        # 3b. APK contents + certificate ----------------------------------------
        r["contents"] = inspect_contents(apk)
        r["signing"] = _analyze_cert(r["package"], extract_signing(raw, apk), r["tags"], reasons)

        entry_names = "\n".join(names)

    sb = r["score_breakdown"]

    # 4. Behaviors (deduped across dex) ----------------------------------
    found_behaviors = set()
    for name, rule in APK_BEHAVIORS.items():
        n = len(re.findall(rule["pattern"], text))
        if n:
            found_behaviors.add(name)
            r["behaviors"].append({"name": name, "count": n, "score": rule["weight"]})
            sb["behaviors"] += rule["weight"]
            reasons.append((rule["weight"], "behaviors", f"API: {name} (x{n})"))

    # 5. Permission score (capped) + combos ---------------------
    perm_score = sum(APK_PERMISSIONS[p] for p in r["permissions"])
    sb["permissions"] = min(perm_score, PERM_SCORE_CAP)
    for p in r["permissions"]:
        src = r["components"]["bound_permissions"].get(p)
        reasons.append((APK_PERMISSIONS[p], "permissions",
                        f"Permission {p}" + (f" (on component {src.rsplit('.', 1)[-1]})" if src else "")))
    for combo in APK_PERM_COMBOS:
        if all(p in short_perms for p in combo.get("perms", [])) and \
           all(b in found_behaviors for b in combo.get("behaviors", [])) and \
           (not combo.get("any_of") or any(p in short_perms for p in combo["any_of"])):
            r["combos"].append({"name": combo["name"], "score": combo["weight"]})
            sb["combos"] += combo["weight"]
            reasons.append((combo["weight"], "combos", combo["name"]))

    hc = APK_HIDDEN_CONTROL
    if any(p in short_perms for p in hc["needs_any"]) and any(t in r["tags"] for t in hc["hiding_tags"]):
        r["combos"].append({"name": hc["name"], "score": hc["weight"]})
        sb["combos"] += hc["weight"]
        reasons.append((hc["weight"], "combos", hc["name"]))

    # 6. VirusTotal-style tags --------------------------------------------
    for tag, pattern in APK_TAG_PATTERNS.items():
        if re.search(pattern, text):
            r["tags"].append(tag)
    if short_perms & {"ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION"} and "checks-gps" not in r["tags"]:
        r["tags"].append("checks-gps")
    r["obfuscation"] = _obfuscation_stats(text)
    if r["obfuscation"]["total_classes"] >= 50 and r["obfuscation"]["ratio"] >= 0.5:
        r["tags"].append("obfuscated")
    if re.search(APK_MOD_MARKER, text):
        r["tags"].append("mod-markers")
    r["tags"] = sorted(set(r["tags"]))
    sb["tags"] = sum(APK_TAG_SCORES.get(t, 0) for t in r["tags"])
    for t in r["tags"]:
        w = APK_TAG_SCORES.get(t, 0)
        if w:
            reasons.append((w, "tags", f"Tag: {t}"))

    # 7. PUA/Riskware families -----------------------------------------
    mfx = r["manifest"] or {}
    haystack = "\n".join([
        r["package"] or "", entry_names, text,
        "\n".join(mfx.get("services", [])), "\n".join(mfx.get("receivers", [])),
        "\n".join(mfx.get("activities", [])),
    ])
    for fam, rule in APK_FAMILIES.items():
        hits = [p for p in rule["strong"] if re.search(p, haystack, re.IGNORECASE)]
        if hits:
            r["families"].append({"family": fam, "label": rule["label"],
                                  "kind": rule["kind"], "matched": len(hits)})
            sb["families"] += rule["weight"]
            reasons.append((rule["weight"], "families", f"Family {rule['label']}"))

    # 8. IOC -------------------------------------------------------------
    r["iocs"] = _clean_iocs(text)
    ioc_score = 0
    for name, rule in APK_IOC_RULES.items():
        found = sorted(set(re.findall(rule["pattern"], text)))
        if found:
            ioc_score += rule["weight"]
            r["ioc_hits"].append({"name": name, "score": rule["weight"], "sample": found[0][:80]})
            reasons.append((rule["weight"], "iocs", f"IOC: {name}"))
    sb["iocs"] = min(ioc_score, APK_IOC_CAP)

    # 9. Component / cert / contents score --------------------------------------
    sb["components"] = r["components"]["score"]
    sb["cert"] = r["signing"]["score"]
    sb["contents"] = min(sum(f["score"] for f in r["contents"]["findings"]), 30)
    for f in r["contents"]["findings"]:
        reasons.append((f["score"], "contents", f"{f['name']}: {f['detail']}"))

    r["reasons"] = [{"points": p, "category": c, "text": t}
                    for p, c, t in sorted(reasons, key=lambda x: -x[0])]
    r["score"] = round(sum(sb.values()), 1)
    return r
