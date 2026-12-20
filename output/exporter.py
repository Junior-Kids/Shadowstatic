import json
import html as html_lib
from datetime import datetime


def build_report(result):
    info, db, beh = result["info"], result["db"], result["beh"]
    report = {
        "meta": {"tool": "ShadowStatic", "version": "3.1",
                 "generated_at": datetime.now().isoformat(timespec="seconds")},
        "kind": result["kind"],
        "file_info": {
            "name": info["name"], "size": info["size"], "lines": info["lines"],
            "type": info["type"], "magic": info["magic"],
            "entropy": round(info["entropy"], 2), "hashes": info["hashes"],
        },
        "engines": {"summary": result["engine_summary"], "list": result["engines"]},
        "obfuscation": result["obf"]["detections"],
        "deobfuscation": {k: len(v) for k, v in result["decoded"].items()},
        "behavior": {
            "detections": beh["detections"],
            "category_breakdown": beh.get("category_breakdown", {}),
            "score": beh["score"], "execution_pattern": result["pattern"],
        },
        "database_matches": {
            "hash_matches": db["results"]["hash_matches"],
            "rule_matches": db["results"]["rule_matches"],
            "category_breakdown": db.get("category_breakdown", {}),
            "score": db["score"],
            "force_critical": db.get("force_critical", False),
            "force_reason": db.get("force_reason"),
        },
        "iocs": result["iocs"],
        "verdict": {"status": result["status"], "risk": result["risk"],
                    "score_breakdown": result["breakdown"]},
    }
    apk = result.get("apk")
    if apk:
        report["apk"] = {k: apk[k] for k in (
            "package", "manifest", "all_permissions", "permissions", "behaviors",
            "combos", "families", "tags", "native_libs", "dex_count",
            "obfuscation", "score_breakdown", "notes", "permission_groups",
            "signing", "components", "contents", "ioc_hits", "reasons")}
    return report


def export_json(report, out_path):
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False, default=str)
    return out_path


def _risk_color(risk):
    return {"LOW": "#2ecc71", "MEDIUM": "#f1c40f", "HIGH": "#e67e22",
            "CRITICAL": "#e74c3c"}.get(risk, "#95a5a6")


def _esc(x):
    return html_lib.escape(str(x))


def export_html(report, out_path):
    fi, beh = report["file_info"], report["behavior"]
    db, v = report["database_matches"], report["verdict"]
    eng = report["engines"]
    risk_color = _risk_color(v["risk"])

    def rows(items, cols):
        return "".join("<tr>" + "".join(f"<td>{_esc(it.get(c, ''))}</td>" for c in cols) + "</tr>" for it in items)

    eng_rows = "".join(
        f"<tr><td>{_esc(e['engine'])}</td>"
        f"<td class=\"{'bad' if e['detected'] else 'ok'}\">{_esc(e['result'])}</td></tr>"
        for e in eng["list"])

    ioc_html = ""
    for t, values in report["iocs"].items():
        ioc_html += f"<h3>{_esc(t)} ({len(values)})</h3><ul>" + "".join(f"<li>{_esc(x)}</li>" for x in values[:50]) + "</ul>"

    force_html = ""
    if db.get("force_critical"):
        force_html = f'<div class="force-critical">AUTO-CRITICAL OVERRIDE: {_esc(db.get("force_reason"))}</div>'

    apk_html = ""
    apk = report.get("apk")
    if apk:
        mf = apk.get("manifest") or {}
        sg, comp, ct = apk["signing"], apk["components"], apk.get("contents") or {}
        chips = "".join(f'<span class="chip">{_esc(t)}</span>' for t in apk["tags"])
        fams = "".join(f'<span class="chip bad-chip">{_esc(f["label"])}</span>' for f in apk["families"])
        certs = "".join(
            f"<tr><th>Subject</th><td>{_esc(c['subject'])}</td></tr>"
            f"<tr><th>Issuer</th><td>{_esc(c['issuer'])}</td></tr>"
            f"<tr><th>Validity</th><td>{_esc(c['not_before'])} &rarr; {_esc(c['not_after'])}</td></tr>"
            f"<tr><th>Algorithm</th><td>{_esc(c['sig_algo'])}</td></tr>"
            f"<tr><th>SHA-256</th><td><code>{_esc(c['sha256'])}</code></td></tr>"
            for c in sg["certificates"]) or "<tr><td>No readable certificate</td></tr>"
        groups = "".join(f"<tr><th>{_esc(g)}</th><td>{_esc(', '.join(p))}</td></tr>"
                         for g, p in apk.get("permission_groups", {}).items()) or "<tr><td>None</td></tr>"
        findings = "".join(f"<tr><td>{_esc(f['name'])}</td><td>{_esc(f['detail'])}</td><td>+{_esc(f['score'])}</td></tr>"
                           for f in ct.get("findings", [])) or '<tr><td colspan="3">No findings</td></tr>'
        why = "".join(f"<tr><td>+{_esc(r['points'])}</td><td>{_esc(r['category'])}</td><td>{_esc(r['text'])}</td></tr>"
                      for r in apk["reasons"]) or '<tr><td colspan="3">-</td></tr>'
        ioc_rows = "".join(f"<tr><td>{_esc(h['name'])}</td><td>{_esc(h['sample'])}</td><td>+{_esc(h['score'])}</td></tr>"
                           for h in apk["ioc_hits"])
        apk_html = f"""
  <h2>Android APK</h2>
  <p>{fams}{chips}</p>
  <table>
    <tr><th>Package</th><td>{_esc(apk.get('package') or '-')}</td></tr>
    <tr><th>App label</th><td>{_esc(mf.get('app_label') or '-')}</td></tr>
    <tr><th>Version</th><td>{_esc(mf.get('version_name') or '-')} (code {_esc(mf.get('version_code') or '-')})</td></tr>
    <tr><th>SDK min / target</th><td>{_esc(mf.get('min_sdk') or '-')} / {_esc(mf.get('target_sdk') or '-')}</td></tr>
    <tr><th>Combos</th><td>{_esc('; '.join(c['name'] for c in apk['combos']) or 'None')}</td></tr>
  </table>
  <h2>Signing certificate ({_esc(', '.join(sg['schemes']) or 'none')})</h2>
  <table>{certs}<tr><th>Local trusted-cert check</th><td>{_esc(sg['trust'])}</td></tr></table>
  <h2>Dangerous permissions</h2><table>{groups}</table>
  <h2>Components</h2>
  <table>
    <tr><th>Auto-start (BOOT)</th><td>{_esc(', '.join(comp['boot_receivers']) or '-')}</td></tr>
    <tr><th>SMS receivers</th><td>{_esc(', '.join(comp['sms_receivers']) or '-')}</td></tr>
    <tr><th>Component-bound permissions</th><td>{_esc(', '.join(comp['bound_permissions']) or '-')}</td></tr>
  </table>
  <h2>APK contents ({_esc(ct.get('total_entries', 0))} entries)</h2>
  <table><tr><th>Finding</th><th>Detail</th><th>Score</th></tr>{findings}</table>
  {('<h2>IOC patterns</h2><table><tr><th>Pattern</th><th>Example</th><th>Score</th></tr>' + ioc_rows + '</table>') if ioc_rows else ''}
  <h2>Score reasons</h2>
  <table><tr><th>Points</th><th>Category</th><th>Reason</th></tr>{why}</table>"""

    doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ShadowStatic Report - {_esc(fi['name'])}</title>
<style>
  :root {{ color-scheme: light dark; }}
  body {{ font-family: 'Segoe UI', Arial, sans-serif; background:#0d1117; color:#c9d1d9; margin:0; padding:24px; }}
  h1 {{ color:#58a6ff; }}
  h2 {{ border-bottom:1px solid #30363d; padding-bottom:6px; margin-top:32px; }}
  table {{ width:100%; border-collapse:collapse; margin:12px 0; }}
  th, td {{ text-align:left; padding:8px 10px; border-bottom:1px solid #30363d; font-size:14px; word-break:break-all; }}
  th {{ background:#161b22; }}
  .badge {{ display:inline-block; padding:6px 16px; border-radius:6px; font-weight:bold; color:#0d1117; background:{risk_color}; }}
  .force-critical {{ background:#e74c3c; color:#fff; padding:10px 14px; border-radius:6px; margin:12px 0; font-weight:bold; }}
  .meta {{ color:#8b949e; font-size:13px; }}
  .bad {{ color:#f85149; }} .ok {{ color:#3fb950; }}
  .chip {{ display:inline-block; background:#21262d; border-radius:12px; padding:3px 12px; margin:2px; font-size:13px; }}
  .bad-chip {{ background:#5a1d1d; color:#ffa198; }}
  code {{ background:#161b22; padding:2px 6px; border-radius:4px; }}
</style>
</head>
<body>
  <h1>ShadowStatic Report</h1>
  <p class="meta">Generated: {_esc(report['meta']['generated_at'])}</p>

  <h2>Final Verdict</h2>
  <p><span class="badge">{_esc(v['risk'])}</span> &nbsp; Score: <b>{_esc(v['score_breakdown']['total'])}</b>
     &nbsp; Engines: <b>{eng['summary']['detected']}/{eng['summary']['total']}</b></p>
  <p>{_esc(v['status'])}</p>
  {force_html}

  <h2>Detection (local engines)</h2>
  <table><tr><th>Engine</th><th>Result</th></tr>{eng_rows}</table>
  {apk_html}

  <h2>File Information</h2>
  <table>
    <tr><th>Name</th><td>{_esc(fi['name'])}</td></tr>
    <tr><th>Size</th><td>{_esc(fi['size'])} bytes</td></tr>
    <tr><th>Type</th><td>{_esc(fi['type'])}</td></tr>
    <tr><th>Entropy</th><td>{_esc(fi['entropy'])} / 8.00</td></tr>
    <tr><th>SHA-256</th><td><code>{_esc(fi['hashes'].get('sha256',''))}</code></td></tr>
    <tr><th>SHA-1</th><td><code>{_esc(fi['hashes'].get('sha1',''))}</code></td></tr>
    <tr><th>MD5</th><td><code>{_esc(fi['hashes'].get('md5',''))}</code></td></tr>
  </table>

  <h2>Behavior (score: {_esc(beh['score'])})</h2>
  <table><tr><th>Name</th><th>Count</th><th>Score</th><th>Category</th></tr>{rows(beh['detections'], ['name','count','score','category']) or '<tr><td colspan="4">None detected</td></tr>'}</table>

  <h2>Database Rule Matches (score: {_esc(db['score'])})</h2>
  <table><tr><th>ID</th><th>Name</th><th>Category</th><th>Weight</th></tr>{rows(db['rule_matches'], ['id','name','category','weight']) or '<tr><td colspan="4">No matches</td></tr>'}</table>

  <h2>Indicators of Compromise</h2>
  {ioc_html or '<p>No IOCs found.</p>'}

  <h2>Obfuscation</h2>
  <table><tr><th>Name</th><th>Count</th></tr>{rows(report['obfuscation'], ['name','count']) or '<tr><td colspan="2">None detected</td></tr>'}</table>

  <p class="meta">Static analysis only. Execution not performed. Results may include false positives/negatives; verify manually.</p>
</body>
</html>"""
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(doc)
    return out_path
