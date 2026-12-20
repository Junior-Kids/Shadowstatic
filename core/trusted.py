"""Local trusted-cert store (offline): package -> SHA-256 fingerprints.

Add with `analyzer.py --trust-cert official.apk`. Same package with a different
cert is later flagged as a likely mod/repack. Nothing is sent anywhere.
"""
import json
import os

from core.config import config_dir


def _path():
    return os.path.join(config_dir(), "trusted_certs.json")


def load():
    try:
        with open(_path(), "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def add(package, fingerprints):
    data = load()
    cur = set(data.get(package, []))
    cur.update(fingerprints)
    data[package] = sorted(cur)
    os.makedirs(config_dir(), exist_ok=True)
    with open(_path(), "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    return _path()


def check(package, fingerprints):
    """Return 'unknown' | 'match' | 'mismatch' | 'unsigned'."""
    known = load().get(package)
    if not known:
        return "unknown"
    if not fingerprints:
        return "unsigned"
    return "match" if set(fingerprints) & set(known) else "mismatch"
