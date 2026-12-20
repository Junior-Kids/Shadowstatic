#LAMMER MAU REHAME KAH??
#WKWKKWKW, MER LAMMER 
import sys
import os
import json
import argparse
import hashlib

from core.pipeline import scan_file
from core import history
from core import trusted
from analysis.apk_scanner import scan_apk
from utils.banner import show_banner
from output.reporter import (
    print_file_info, print_obfuscation, print_deobfuscation, print_behavior,
    print_iocs, print_verdict, print_db_matches, print_apk_report,
    print_engines, print_summary_table,
)
from output.colors import C
from output.exporter import build_report, export_json, export_html

MAX_BATCH_BYTES = 150 * 1024 * 1024


def show_help():
    show_banner()
    print(f"""
{C.INFO}=================================================={C.END}
{C.BOLD}  ShadowStatic - Advanced Static Analyzer (v3.1){C.END}
{C.INFO}=================================================={C.END}

{C.BOLD}USAGE:{C.END}
  python3 analyzer.py {C.WARN}<file>{C.END}                 scan a single file
  python3 analyzer.py --batch {C.WARN}<folder>{C.END} --only-apk  scan .apk files only
  python3 analyzer.py --trust-cert {C.WARN}<official.apk>{C.END}   store official APK cert (mod/repack detection)
  python3 analyzer.py --trusted                list trusted packages
  python3 analyzer.py --batch {C.WARN}<folder>{C.END}       scan a folder (recursive)
  python3 analyzer.py --history [N]            recent scan history

{C.BOLD}SUPPORTED:{C.END}
  Android APK (.apk) | Python | PHP | Bash | PowerShell | JavaScript | C/C++

{C.BOLD}OPTIONS:{C.END}
  {C.OK}--export json|html|both{C.END}   Export report (-o sets filename prefix)
  {C.OK}--only-apk{C.END}                (batch) scan APK files only
  {C.OK}--trust-cert APK{C.END}          Register cert from an OFFICIAL APK (offline, no APIs)
  {C.OK}--use-cache{C.END}               Reuse previous result if file + rules are identical
  {C.OK}--no-history{C.END}              Don't record the scan in history
  {C.OK}-h, --help{C.END}                This help

{C.BOLD}DATABASE (OFFLINE):{C.END}
  python3 import_corpus.py /path/to/malware/folder

{C.INFO}=================================================={C.END}
{C.FAIL}[!] DISCLAIMER:{C.END} Static analysis only. Files are never executed.
{C.FAIL}[!] WARNING:{C.END} Results may be false positives/negatives. Verify manually!
{C.INFO}=================================================={C.END}
""")
    sys.exit(0)


def print_full(result):
    info = result["info"]
    print_file_info(info)
    if result["kind"] == "apk":
        print_apk_report(result["apk"])
    else:
        print_obfuscation(result["obf"])
        print_deobfuscation(result["decoded"])
        print_behavior(result["beh"], result["pattern"])
    print_db_matches(result["db"])
    print_iocs(result["iocs"], verbose=False)
    print_engines(result["engines"], result["engine_summary"])
    print_verdict(result["status"], result["risk"], result["breakdown"], result["beh"])


def export_reports(report, args, default_base):
    base = args.output or default_base
    written = []
    if args.export in ("json", "both"):
        written.append(export_json(report, f"{base}.shadowstatic.json"))
    if args.export in ("html", "both"):
        written.append(export_html(report, f"{base}.shadowstatic.html"))
    print(f"\n{C.OK}[+] Report exported:{C.END}")
    for w in written:
        print(f"    -> {w}")


def cmd_history(n):
    show_banner()
    rows = history.recent(n)
    if not rows:
        print("No scan history yet.")
        return
    print(f"{C.BOLD}{'TIME':<20} {'FILE':<28} {'TYPE':<7} {'RISK':<9} {'SCORE':>6}  ENG   SHA256{C.END}")
    for ts, name, kind, risk, score, det, total, sha in rows:
        name = name if len(name) <= 27 else name[:24] + "..."
        print(f"{ts:<20} {name:<28} {kind:<7} {risk:<9} {score:>6}  {det}/{total}   {sha}")


def cmd_trust(path):
    show_banner()
    if not os.path.isfile(path):
        print(f"{C.FAIL}[-] File not found: {path}{C.END}")
        sys.exit(1)
    apk = scan_apk(path)
    fps = [c["sha256"] for c in apk["signing"]["certificates"]]
    if not apk["valid"] or not apk["package"] or not fps:
        print(f"{C.FAIL}[-] Not a validly signed APK (package/cert unreadable).{C.END}")
        sys.exit(1)
    where = trusted.add(apk["package"], fps)
    print(f"{C.OK}[+] Trusted: {apk['package']}{C.END}")
    for fp in fps:
        print(f"    SHA-256 cert: {fp}")
    print(f"    Saved to     : {where}")
    print(f"{C.WARN}[!] Make sure this APK really comes from an official source (Play Store / developer site).{C.END}")


def cmd_trusted():
    show_banner()
    data = trusted.load()
    if not data:
        print("No trusted packages yet. Use: python3 analyzer.py --trust-cert official.apk")
        return
    for pkg, fps in sorted(data.items()):
        print(f"{C.BOLD}{pkg}{C.END}")
        for fp in fps:
            print(f"    {fp}")


def cmd_batch(folder, args):
    show_banner()
    if not os.path.isdir(folder):
        print(f"{C.FAIL}[-] Invalid folder: {folder}{C.END}")
        sys.exit(1)
    rows, reports = [], []
    for root, _, files in os.walk(folder):
        for fname in sorted(files):
            path = os.path.join(root, fname)
            if args.only_apk and not fname.lower().endswith(".apk"):
                continue
            try:
                if os.path.getsize(path) > MAX_BATCH_BYTES:
                    print(f"{C.WARN}[!] Skipped (too large): {path}{C.END}")
                    continue
                result = scan_file(path)
                report = build_report(result)
                report["path"] = path
                if not args.no_history:
                    history.record(report)
                reports.append(report)
                rows.append({"name": os.path.relpath(path, folder), "kind": result["kind"],
                             "risk": result["risk"], "score": result["breakdown"]["total"],
                             "det": result["engine_summary"]["detected"],
                             "total": result["engine_summary"]["total"]})
            except Exception as e:
                print(f"{C.WARN}[!] Scan failed {path}: {e}{C.END}")
    print_summary_table(rows)
    counts = {}
    for r in rows:
        counts[r["risk"]] = counts.get(r["risk"], 0) + 1
    print(f"\n{C.BOLD}[+] Total {len(rows)} file:{C.END} " + ", ".join(f"{k}={v}" for k, v in sorted(counts.items())))
    if args.export:
        out = f"{args.output or 'batch'}.shadowstatic.batch.json"
        with open(out, "w", encoding="utf-8") as f:
            json.dump(reports, f, indent=2, ensure_ascii=False, default=str)
        print(f"{C.OK}[+] Batch report -> {out}{C.END}")


def main():
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("file", nargs="?")
    parser.add_argument("-h", "--help", action="store_true")
    parser.add_argument("--export", choices=["json", "html", "both"], default=None)
    parser.add_argument("-o", "--output", default=None)
    parser.add_argument("--only-apk", action="store_true")
    parser.add_argument("--trust-cert", metavar="APK", default=None)
    parser.add_argument("--trusted", action="store_true")
    parser.add_argument("--batch", metavar="FOLDER", default=None)
    parser.add_argument("--history", nargs="?", const=20, type=int, default=None)
    parser.add_argument("--use-cache", action="store_true")
    parser.add_argument("--no-history", action="store_true")
    args = parser.parse_args()

    if args.trust_cert:
        return cmd_trust(args.trust_cert)
    if args.trusted:
        return cmd_trusted()
    if args.history is not None:
        return cmd_history(args.history)
    if args.batch:
        return cmd_batch(args.batch, args)
    if args.help or not args.file:
        show_help()

    if not os.path.exists(args.file):
        show_banner()
        print(f"{C.FAIL}[-] File not found: {args.file}{C.END}")
        sys.exit(1)

    show_banner()

    if args.use_cache:
        with open(args.file, "rb") as f:
            sha = hashlib.sha256(f.read()).hexdigest()
        cached = history.find_cached(sha)
        if cached:
            v, eng = cached["verdict"], cached["engines"]["summary"]
            print(f"{C.INFO}[cache] Same file + rules as scan from {cached['_cached_at']}; rescan skipped.{C.END}")
            print(f"        Status  : {v['status']}\n        Risk    : {v['risk']} (score {v['score_breakdown']['total']})"
                  f"\n        Engines : {eng['detected']}/{eng['total']}")
            if args.export:
                export_reports(cached, args, os.path.splitext(os.path.basename(args.file))[0])
            return

    result = scan_file(args.file)
    print_full(result)

    report = build_report(result)
    if not args.no_history:
        history.record(report)
    if args.export:
        export_reports(report, args, os.path.splitext(os.path.basename(args.file))[0])


if __name__ == "__main__":
    main()
