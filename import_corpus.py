#!/usr/bin/env python3
import os
import sys
import json
import hashlib
from datetime import datetime

DB_PATH = os.path.join(os.path.dirname(__file__), "database", "signatures.json")

def get_hashes(filepath):
    with open(filepath, "rb") as f:
        data = f.read()
    return {
        "md5": hashlib.md5(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest()
    }

def import_folder(folder):
    if not os.path.exists(DB_PATH):
        print("[-] Database file not found!")
        return

    with open(DB_PATH, "r", encoding="utf-8") as f:
        db = json.load(f)

    if "hashes" not in db: db["hashes"] = {}
    if "entries" not in db["hashes"]: db["hashes"]["entries"] = []

    count = 0
    print(f"[*] Scanning folder: {folder}")
    
    for root, _, files in os.walk(folder):
        for fname in files:
            fpath = os.path.join(root, fname)
            try:
                h = get_hashes(fpath)
                exists = any(e.get("sha256") == h["sha256"] for e in db["hashes"]["entries"])
                if not exists:
                    entry = {
                        "sha256": h["sha256"],
                        "md5": h["md5"],
                        "family": "local_corpus",
                        "category": "unknown",
                        "severity": "high",
                        "source": "local_import",
                        "first_seen": datetime.now().strftime("%Y-%m-%d"),
                        "added": datetime.now().strftime("%Y-%m-%d"),
                        "notes": f"Imported from {fname}"
                    }
                    db["hashes"]["entries"].append(entry)
                    count += 1
                    print(f"  [+] {fname} -> {h['sha256'][:16]}...")
            except Exception as e:
                print(f"  [-] Failed to read {fname}: {e}")

    with open(DB_PATH, "w", encoding="utf-8") as f:
        json.dump(db, f, indent=2)

    print(f"\n[+] Done. {count} new hashes added to the local database.")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python3 import_corpus.py <malware_folder>")
        sys.exit(1)
    
    folder = sys.argv[1]
    if not os.path.isdir(folder):
        print("[-] Invalid folder!")
        sys.exit(1)
        
    import_folder(folder)
