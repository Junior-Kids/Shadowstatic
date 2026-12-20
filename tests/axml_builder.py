"""AXML builder + test APKs; mimics the real format (manifest, v1/v2 signatures)."""
import struct, io, zipfile

RES = {"name": 0x01010003, "debuggable": 0x0101000F, "exported": 0x01010010,
       "minSdkVersion": 0x0101020C, "targetSdkVersion": 0x01010270,
       "versionCode": 0x0101021B, "versionName": 0x0101021C,
       "label": 0x01010001, "permission": 0x01010006, "enabled": 0x0101000E,
       "priority": 0x0101001C}


def _pool(strings, utf8):
    blobs = []
    for s in strings:
        if utf8:
            b = s.encode("utf-8"); blobs.append(bytes([len(s), len(b)]) + b + b"\0")
        else:
            blobs.append(struct.pack("<H", len(s)) + s.encode("utf-16-le") + b"\0\0")
    offs, cur = [], 0
    for b in blobs:
        offs.append(cur); cur += len(b)
    data = b"".join(blobs)
    data += b"\0" * ((4 - len(data) % 4) % 4)
    start = 28 + 4 * len(strings)
    size = start + len(data)
    hdr = struct.pack("<HHIIIIII", 1, 28, size, len(strings), 0, 0x100 if utf8 else 0, start, 0)
    return hdr + struct.pack(f"<{len(offs)}I", *offs) + data


def build_axml(elements, utf8=False, blank_attr_names=False):
    """elements: list of (tag, attrs) = start element; (tag, None) = end element."""
    strings = list(RES)
    def sid(s):
        if s not in strings: strings.append(s)
        return strings.index(s)
    body = b""
    for tag, attrs in elements:
        ti = sid(tag)
        if attrs is None:   # END_ELEMENT
            body += struct.pack("<HHIII", 0x0103, 16, 24, 1, 0xFFFFFFFF)
            body += struct.pack("<II", 0xFFFFFFFF, ti)
            continue
        ab = b""
        for k, v in attrs.items():
            ni = sid(k)
            if isinstance(v, bool): raw, dt, d = 0xFFFFFFFF, 0x12, (0xFFFFFFFF if v else 0)
            elif isinstance(v, int): raw, dt, d = 0xFFFFFFFF, 0x10, v
            else: raw = sid(v); dt, d = 0x03, raw
            ab += struct.pack("<IIIHBBI", 0xFFFFFFFF, ni, raw, 8, 0, dt, d)
        size = 36 + len(ab)
        body += struct.pack("<HHIII", 0x0102, 16, size, 1, 0xFFFFFFFF)
        body += struct.pack("<IIHHHHHH", 0xFFFFFFFF, ti, 20, 20, len(attrs), 0, 0, 0) + ab
    if blank_attr_names:   # blank attribute names -> parser must use resource IDs
        for n in RES: strings[strings.index(n)] = ""
    pool = _pool(strings, utf8)
    resmap = struct.pack("<HHI", 0x0180, 8, 8 + 4 * len(RES)) + struct.pack(f"<{len(RES)}I", *RES.values())
    total = 8 + len(pool) + len(resmap) + len(body)
    return struct.pack("<HHI", 3, 8, total) + pool + resmap + body


def manifest(package, perms=(), services=(), debuggable=False, components=(),
             launcher=True, label=None, **kw):
    """components: [{"type": "service"|"receiver", "name", "permission", "exported",
                     "actions": [...], "priority": int}]"""
    E = []
    def start(t, a): E.append((t, a))
    def end(t): E.append((t, None))
    start("manifest", {"package": package, "versionName": "1.2.3", "versionCode": 42})
    start("uses-sdk", {"minSdkVersion": 21, "targetSdkVersion": 33}); end("uses-sdk")
    for p in perms:
        start("uses-permission", {"name": "android.permission." + p}); end("uses-permission")
    app = {"debuggable": debuggable}
    if label: app["label"] = label
    start("application", app)
    for s in services:
        start("service", {"name": s}); end("service")
    for c in components:
        attrs = {"name": c["name"]}
        if c.get("permission"): attrs["permission"] = c["permission"]
        if c.get("exported") is not None: attrs["exported"] = c["exported"]
        start(c["type"], attrs)
        if c.get("actions"):
            fa = {"priority": c["priority"]} if c.get("priority") else {}
            start("intent-filter", fa)
            for a in c["actions"]:
                start("action", {"name": a}); end("action")
            end("intent-filter")
        end(c["type"])
    start("activity", {"name": package + ".Main"})
    if launcher:
        start("intent-filter", {})
        start("action", {"name": "android.intent.action.MAIN"}); end("action")
        start("category", {"name": "android.intent.category.LAUNCHER"}); end("category")
        end("intent-filter")
    end("activity")
    end("application"); end("manifest")
    return build_axml(E, **kw)


# ---------- DER / signing ----------
def der(tag, content):
    n = len(content)
    ln = bytes([n]) if n < 0x80 else (bytes([0x81, n]) if n < 0x100 else bytes([0x82]) + n.to_bytes(2, "big"))
    return bytes([tag]) + ln + content


def pkcs7(cert_ders):
    oid_signed = der(0x06, bytes.fromhex("2A864886F70D010702"))
    oid_data = der(0x06, bytes.fromhex("2A864886F70D010701"))
    sd = der(0x30, der(0x02, b"\x01") + der(0x31, b"") + der(0x30, oid_data)
             + der(0xA0, b"".join(cert_ders)) + der(0x31, b""))
    return der(0x30, oid_signed + der(0xA0, sd))


def _lp(b): return struct.pack("<I", len(b)) + b


def sig_block(cert_ders, block_id=0x7109871A):
    certs = b"".join(_lp(c) for c in cert_ders)
    signed_data = _lp(b"") + _lp(certs) + _lp(b"")
    signer = _lp(signed_data) + _lp(b"") + _lp(b"")
    value = _lp(_lp(signer))
    pair = struct.pack("<QI", 4 + len(value), block_id) + value
    size = len(pair) + 24
    return struct.pack("<Q", size) + pair + struct.pack("<Q", size) + b"APK Sig Block 42"


def _insert_block(raw, block):
    eocd = raw.rfind(b"PK\x05\x06")
    cd = struct.unpack_from("<I", raw, eocd + 16)[0]
    out = bytearray(raw[:cd] + block + raw[cd:])
    struct.pack_into("<I", out, eocd + len(block) + 16, cd + len(block))
    return bytes(out)


def make_apk(path, manifest_bytes, dex_strings=(), elf=False, extra=None,
             v1_certs=None, v2_certs=None, block_id=0x7109871A):
    dex = b"dex\n035\0" + b"\0".join(s.encode() for s in dex_strings)
    bio = io.BytesIO()
    with zipfile.ZipFile(bio, "w") as z:
        z.writestr("AndroidManifest.xml", manifest_bytes)
        z.writestr("classes.dex", dex)
        if elf: z.writestr("lib/arm64-v8a/libnative.so", b"\x7fELF" + b"\0" * 60)
        if v1_certs: z.writestr("META-INF/CERT.RSA", pkcs7(v1_certs))
        for n, d in (extra or {}).items(): z.writestr(n, d)
    raw = bio.getvalue()
    if v2_certs:
        raw = _insert_block(raw, sig_block(v2_certs, block_id))
    with open(path, "wb") as f:
        f.write(raw)
