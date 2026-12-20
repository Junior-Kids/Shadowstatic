"""Static APK content inspection: hidden payloads, disguised files, ZIP anomalies.
Everything is read as bytes; nothing is executed or extracted to disk."""
import io
import math
import zipfile
from collections import Counter

SAMPLE_BYTES = 256 * 1024
MAX_INSPECT = 150 * 1024 * 1024
MEDIA_EXT = {"png", "jpg", "jpeg", "gif", "webp", "bmp", "ico", "mp3", "ogg", "mp4",
             "m4a", "wav", "ttf", "otf", "woff", "woff2", "jar", "zip", "gz", "br"}
DISGUISE_EXT = {"png", "jpg", "jpeg", "gif", "webp", "bmp", "ico", "mp3", "ogg", "txt",
                "dat", "db", "bin", "json", "xml", "html", "css", "ttf", "wav"}
PAYLOAD_DIRS = ("assets/", "res/raw/", "res/xml/", "res/drawable", "res/mipmap")
IMAGE_AUDIO_EXT = {"png", "jpg", "jpeg", "gif", "webp", "bmp", "ico", "mp3", "ogg", "wav"}
IMAGE_MAGIC = (b"\x89PNG", b"\xff\xd8\xff", b"GIF8", b"RIFF", b"OggS", b"ID3", b"BM")


def _entropy(data):
    if not data:
        return 0.0
    n, h = len(data), 0.0
    for c in Counter(data).values():
        p = c / n
        h -= p * math.log2(p)
    return h


def _kind(head):
    if head[:4] == b"\x7fELF":
        return "elf"
    if head[:4] == b"dex\n":
        return "dex"
    if head[:4] == b"PK\x03\x04":
        return "zip"
    if head[:2] == b"#!":
        return "script"
    return None


def inspect_contents(zf):
    r = {"total_entries": 0, "total_uncompressed": 0,
         "counts": {"dex": 0, "native": 0, "assets": 0, "resources": 0, "meta_inf": 0},
         "abis": [], "findings": [], "notes": []}
    names = zf.namelist()
    infos = zf.infolist()
    r["total_entries"] = len(infos)
    abis = set()

    # --- ZIP anomalies ---
    dup = [n for n, c in Counter(names).items() if c > 1]
    if dup:
        r["findings"].append({"name": "Duplicate ZIP entries", "score": 8,
                              "detail": ", ".join(dup[:3]), "kind": "zip-anomaly"})
    bad = [n for n in names if n.startswith("/") or ".." in n.replace("\\", "/").split("/")]
    if bad:
        r["findings"].append({"name": "Path traversal entry name", "score": 10,
                              "detail": ", ".join(bad[:3]), "kind": "zip-anomaly"})

    for info in infos:
        n = info.filename
        if n.endswith("/"):
            continue
        r["total_uncompressed"] += info.file_size
        low = n.lower()
        ext = low.rsplit(".", 1)[-1] if "." in low.rsplit("/", 1)[-1] else ""
        is_root_dex = "/" not in n and low.endswith(".dex")
        if is_root_dex:
            r["counts"]["dex"] += 1
        elif low.startswith("lib/") and low.endswith(".so"):
            r["counts"]["native"] += 1
            parts = n.split("/")
            if len(parts) >= 3:
                abis.add(parts[1])
        elif low.startswith("assets/"):
            r["counts"]["assets"] += 1
        elif low.startswith("res/"):
            r["counts"]["resources"] += 1
        elif low.startswith("meta-inf/"):
            r["counts"]["meta_inf"] += 1

        if info.file_size > MAX_INSPECT:
            r["notes"].append(f"{n} too large, not inspected.")
            continue
        if info.file_size < 4:
            continue
        try:
            with zf.open(info) as fh:
                head = fh.read(SAMPLE_BYTES)
        except Exception:
            continue
        kind = _kind(head)
        in_payload_dir = low.startswith(PAYLOAD_DIRS)

        # executable disguised as image/text: one finding per file
        disguised = in_payload_dir and (
            (kind in ("dex", "elf") and ext in DISGUISE_EXT) or
            (kind == "zip" and ext in IMAGE_AUDIO_EXT))
        if disguised:
            r["findings"].append({"name": f"Disguised payload (.{ext} containing {kind.upper()})",
                                  "score": 12, "detail": n, "kind": "disguised"})
        elif kind == "dex" and not is_root_dex:
            r["findings"].append({"name": "Hidden DEX outside root", "score": 12,
                                  "detail": n, "kind": "embedded-dex"})
        elif kind == "zip" and (in_payload_dir or ext in ("apk", "jar", "zip", "dat", "bin", "db")):
            try:
                with zipfile.ZipFile(io.BytesIO(zf.read(info))) as inner:
                    inner_names = inner.namelist()
                if "AndroidManifest.xml" in inner_names:
                    r["findings"].append({"name": "Embedded APK (dropper)", "score": 15,
                                          "detail": n, "kind": "embedded-apk"})
                elif any(x.endswith(".dex") for x in inner_names):
                    r["findings"].append({"name": "Archive containing embedded DEX", "score": 12,
                                          "detail": n, "kind": "embedded-dex"})
            except Exception:
                pass
        elif kind == "elf" and in_payload_dir:
            r["findings"].append({"name": "ELF in assets/res (not lib/)", "score": 8,
                                  "detail": n, "kind": "embedded-elf"})
        elif ext in ("png", "jpg", "jpeg", "gif", "mp3", "ogg") and in_payload_dir \
                and not head.startswith(IMAGE_MAGIC) and _entropy(head) > 7.5 and info.file_size >= 10240:
            r["findings"].append({"name": f"File .{ext} with non-matching content (high entropy)",
                                  "score": 6, "detail": n, "kind": "disguised"})
        elif in_payload_dir and ext not in MEDIA_EXT and kind is None \
                and info.file_size >= 10240 and _entropy(head) > 7.5:
            r["findings"].append({"name": "High-entropy asset (encrypted/packed?)",
                                  "score": 5, "detail": f"{n} ({_entropy(head):.2f})",
                                  "kind": "high-entropy"})

    r["abis"] = sorted(abis)
    # dedupe identical findings
    seen, uniq = set(), []
    for f in r["findings"]:
        k = (f["name"], f["detail"])
        if k not in seen:
            seen.add(k)
            uniq.append(f)
    r["findings"] = uniq
    return r
