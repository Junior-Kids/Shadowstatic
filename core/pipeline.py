"""Pure scan pipeline (no printing): file -> result dict. Shared by CLI, batch and export."""
import io
import zipfile
from datetime import datetime

from core.file_info import get_file_info
from core.engines import build_engines, summarize
from analysis.obfuscation import scan_obfuscation
from analysis.behavior import scan_behavior, detect_execution_pattern
from analysis.deobfuscator import extract_and_decode
from analysis.ioc import extract_iocs
from analysis.db_scanner import scan_database
from analysis.apk_scanner import scan_apk
from utils.scorer import get_risk_level


def is_apk(raw):
    if raw[:2] != b"PK":
        return False
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            return "AndroidManifest.xml" in z.namelist()
    except Exception:
        return False


def scan_file(path):
    with open(path, "rb") as f:
        raw = f.read()
    apk_flag = is_apk(raw)
    info = get_file_info(path, raw, is_apk=apk_flag)
    empty_decoded = {"base64": [], "hex": [], "rot13": [], "gzip": []}

    if apk_flag:
        apk = scan_apk(path, raw)
        beh = {
            "detections": [{"name": b["name"], "count": b["count"], "score": b["score"], "category": "apk"}
                           for b in apk["behaviors"]],
            "score": apk["score"], "category_breakdown": apk["score_breakdown"],
        }
        obf = {"detections": ([{"name": "Short identifier names (renamed classes)",
                                "count": apk["obfuscation"]["short_classes"]}]
                              if "obfuscated" in apk["tags"] else []), "score": 0}
        decoded, pattern, iocs = empty_decoded, None, apk["iocs"]
        db = scan_database("", info["hashes"])   # APK: hash match only; text rules are noisy
        total = apk["score"] + db["score"]
        pua = next((f["label"] for f in apk["families"] if f["kind"] == "pua"), None)
        kind = "apk"
    else:
        apk, pua, kind = None, None, "script"
        text = info["text"]
        obf = scan_obfuscation(text)
        decoded = extract_and_decode(text)
        beh = scan_behavior(text, decoded)
        pattern = detect_execution_pattern(text, [d["name"] for d in beh["detections"]])
        iocs = extract_iocs(text)
        db = scan_database(text, info["hashes"])
        total = beh["score"] + db["score"]

    status, risk = get_risk_level(total, force_critical=db.get("force_critical", False),
                                  force_reason=db.get("force_reason"), pua_label=pua)
    result = {
        "kind": kind, "info": info, "apk": apk, "obf": obf, "decoded": decoded,
        "beh": beh, "pattern": pattern, "iocs": iocs, "db": db,
        "status": status, "risk": risk,
        "breakdown": {"beh": beh["score"], "db": db["score"], "total": round(total, 1),
                      "normalized": min(100, round(total))},
        "scanned_at": datetime.now().isoformat(timespec="seconds"),
    }
    result["engines"] = build_engines(result)
    result["engine_summary"] = summarize(result["engines"])
    return result
