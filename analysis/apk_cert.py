"""APK signing-certificate extraction (stdlib only, no openssl).

Sources:
  v1  : META-INF/*.RSA|*.DSA|*.EC (PKCS#7 SignedData)
  v2/3: APK Signing Block (before the ZIP Central Directory)

A mod/pirated APK must be re-signed, so its cert fingerprint differs from the
original: the strongest repack signal. Files are only read as bytes.
"""
import hashlib
import struct
import zipfile
from datetime import datetime

SIG_BLOCK_MAGIC = b"APK Sig Block 42"
BLOCK_IDS = {0x7109871A: "v2", 0xF05368C0: "v3", 0x1B93AD61: "v3.1"}

OIDS = {
    "2.5.4.3": "CN", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST",
    "2.5.4.10": "O", "2.5.4.11": "OU", "1.2.840.113549.1.9.1": "emailAddress",
}
SIG_ALGOS = {
    "1.2.840.113549.1.1.4": "md5WithRSA", "1.2.840.113549.1.1.5": "sha1WithRSA",
    "1.2.840.113549.1.1.11": "sha256WithRSA", "1.2.840.113549.1.1.12": "sha384WithRSA",
    "1.2.840.113549.1.1.13": "sha512WithRSA", "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384", "1.2.840.10040.4.3": "dsa-with-sha1",
    "1.2.840.113549.1.1.10": "rsassa-pss",
}
WEAK_ALGOS = {"md5WithRSA", "sha1WithRSA", "dsa-with-sha1"}


class DERError(Exception):
    pass


# ---------------- DER mini-parser ----------------
def _tlv(data, pos):
    """Return (tag, content_start, content_end). 1-byte tags only (enough for X.509)."""
    if pos + 2 > len(data):
        raise DERError("truncated")
    tag = data[pos]
    ln = data[pos + 1]
    p = pos + 2
    if ln & 0x80:
        n = ln & 0x7F
        if n == 0 or n > 4 or p + n > len(data):
            raise DERError("bad length")
        ln = int.from_bytes(data[p:p + n], "big")
        p += n
    if p + ln > len(data):
        raise DERError("length overflow")
    return tag, p, p + ln


def _children(data, start, end):
    out, pos = [], start
    while pos < end:
        tag, cs, ce = _tlv(data, pos)
        out.append((tag, cs, ce, pos))   # pos = TLV start (for full-DER slices)
        pos = ce
    return out


def _oid(data, cs, ce):
    b = data[cs:ce]
    if not b:
        return ""
    parts = [str(b[0] // 40), str(b[0] % 40)]
    val = 0
    for x in b[1:]:
        val = (val << 7) | (x & 0x7F)
        if not x & 0x80:
            parts.append(str(val))
            val = 0
    return ".".join(parts)


def _name(data, cs, ce):
    """Name ::= SEQUENCE OF SET OF SEQUENCE { OID, value } -> 'CN=..., O=...'"""
    parts = []
    for _t, rs, re_, _ in _children(data, cs, ce):
        for _t2, as_, ae, _ in _children(data, rs, re_):
            kids = _children(data, as_, ae)
            if len(kids) >= 2 and kids[0][0] == 0x06:
                key = OIDS.get(_oid(data, kids[0][1], kids[0][2]), _oid(data, kids[0][1], kids[0][2]))
                val = data[kids[1][1]:kids[1][2]].decode("utf-8", "replace")
                parts.append(f"{key}={val}")
    return ", ".join(parts)


def _time(data, tag, cs, ce):
    s = data[cs:ce].decode("ascii", "replace")
    try:
        if tag == 0x17:     # UTCTime YYMMDDHHMMSSZ
            yy = int(s[:2])
            year = 2000 + yy if yy < 50 else 1900 + yy
            return datetime(year, int(s[2:4]), int(s[4:6]), int(s[6:8]), int(s[8:10]),
                            int(s[10:12]) if s[10:12].isdigit() else 0).isoformat(timespec="seconds")
        return datetime(int(s[:4]), int(s[4:6]), int(s[6:8]), int(s[8:10]), int(s[10:12]),
                        int(s[12:14]) if s[12:14].isdigit() else 0).isoformat(timespec="seconds")
    except ValueError:
        return s


def parse_x509(der):
    """Extract key fields from one DER X.509 certificate."""
    tag, cs, ce = _tlv(der, 0)
    if tag != 0x30:
        raise DERError("not a SEQUENCE")
    cert_kids = _children(der, cs, ce)
    tbs = cert_kids[0]
    if tbs[0] != 0x30:
        raise DERError("missing tbsCertificate")
    f = _children(der, tbs[1], tbs[2])
    i = 0
    if f[0][0] == 0xA0:      # [0] version
        i = 1
    serial = der[f[i][1]:f[i][2]].hex()
    algo_oid = _oid(der, *_children(der, f[i + 1][1], f[i + 1][2])[0][1:3])
    issuer = _name(der, f[i + 2][1], f[i + 2][2])
    val = _children(der, f[i + 3][1], f[i + 3][2])
    nb, na = _time(der, val[0][0], val[0][1], val[0][2]), _time(der, val[1][0], val[1][1], val[1][2])
    subject = _name(der, f[i + 4][1], f[i + 4][2])
    return {
        "subject": subject, "issuer": issuer,
        "serial": serial, "not_before": nb, "not_after": na,
        "sig_algo": SIG_ALGOS.get(algo_oid, algo_oid),
        "sha256": hashlib.sha256(der).hexdigest(),
        "sha1": hashlib.sha1(der).hexdigest(),
        "md5": hashlib.md5(der).hexdigest(),
        "self_signed": subject == issuer,
    }


def certs_from_pkcs7(blob):
    """Return all DER certificates from PKCS#7 SignedData (META-INF/*.RSA)."""
    out = []
    tag, cs, ce = _tlv(blob, 0)                       # ContentInfo
    kids = _children(blob, cs, ce)
    ctx = next(k for k in kids if k[0] == 0xA0)       # [0] EXPLICIT content
    sd = _children(blob, ctx[1], ctx[2])[0]           # SignedData SEQUENCE
    for t, s_, e_, _ in _children(blob, sd[1], sd[2]):
        if t == 0xA0:                                 # [0] IMPLICIT certificates
            for ct, cstart, cend, tlv_pos in _children(blob, s_, e_):
                if ct == 0x30:
                    out.append(bytes(blob[tlv_pos:cend]))
    return out


# ---------------- APK Signing Block (v2/v3) ----------------
def _find_eocd(raw):
    i = raw.rfind(b"PK\x05\x06", max(0, len(raw) - 65557))
    if i < 0 or i + 22 > len(raw):
        return None
    return i


def signing_block_certs(raw):
    """Return (schemes:set, [cert_der]) from the APK Signing Block."""
    eocd = _find_eocd(raw)
    if eocd is None:
        return set(), []
    cd_off = struct.unpack_from("<I", raw, eocd + 16)[0]
    if cd_off < 32 or cd_off > len(raw) or raw[cd_off - 16:cd_off] != SIG_BLOCK_MAGIC:
        return set(), []
    size2 = struct.unpack_from("<Q", raw, cd_off - 24)[0]
    start = cd_off - size2 - 8
    if start < 0 or size2 < 24:
        return set(), []
    pos, end = start + 8, cd_off - 24
    schemes, certs = set(), []
    while pos + 12 <= end:
        ln = struct.unpack_from("<Q", raw, pos)[0]
        if ln < 4 or pos + 8 + ln > end:
            break
        bid = struct.unpack_from("<I", raw, pos + 8)[0]
        value = raw[pos + 12:pos + 8 + ln]
        if bid in BLOCK_IDS:
            schemes.add(BLOCK_IDS[bid])
            try:
                certs.extend(_certs_from_scheme_value(value))
            except (struct.error, IndexError):
                pass
        pos += 8 + ln
    return schemes, certs


def _lp(buf, pos):
    """Read a uint32 length-prefixed block. Return (start, end)."""
    n = struct.unpack_from("<I", buf, pos)[0]
    if pos + 4 + n > len(buf):
        raise IndexError("overflow")
    return pos + 4, pos + 4 + n


def _certs_from_scheme_value(value):
    out = []
    s, e = _lp(value, 0)                  # signers (sequence of signers)
    p = s
    while p < e:
        ss, se = _lp(value, p)            # one signer
        sd_s, sd_e = _lp(value, ss)       # signed data
        dg_s, dg_e = _lp(value, sd_s)     # digests
        c_s, c_e = _lp(value, dg_e)       # certificates
        q = c_s
        while q < c_e:
            cs, ce = _lp(value, q)
            out.append(bytes(value[cs:ce]))
            q = ce
        p = se
    return out


# ---------------- Entry point ----------------
def extract_signing(raw, zf):
    """Return dict: schemes, certificates(list), errors(list)."""
    schemes, ders, errors = set(), [], []
    for n in zf.namelist():
        up = n.upper()
        if up.startswith("META-INF/") and up.endswith((".RSA", ".DSA", ".EC")):
            schemes.add("v1")
            try:
                ders.extend(certs_from_pkcs7(zf.read(n)))
            except (DERError, StopIteration, IndexError, KeyError):
                errors.append(f"{n}: unreadable PKCS#7")
    try:
        sch, more = signing_block_certs(raw)
        schemes |= sch
        ders.extend(more)
    except (struct.error, IndexError):
        errors.append("corrupt APK Signing Block")

    certs, seen = [], set()
    for d in ders:
        try:
            c = parse_x509(d)
        except (DERError, IndexError, ValueError):
            errors.append("unreadable X.509 certificate")
            continue
        if c["sha256"] in seen:
            continue
        seen.add(c["sha256"])
        certs.append(c)
    return {"schemes": sorted(schemes), "certificates": certs, "errors": errors}
