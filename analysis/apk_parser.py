"""Android binary XML (AXML) parser for AndroidManifest.xml (stdlib only).

Reads package, SDK, permissions and components from the real manifest structure
instead of string-searching raw bytes.
"""
import struct

CHUNK_STRING_POOL = 0x0001
CHUNK_RESOURCE_MAP = 0x0180
CHUNK_START_ELEMENT = 0x0102
CHUNK_END_ELEMENT = 0x0103
NULL_REF = 0xFFFFFFFF

# android: attribute resource ID -> name. Obfuscated manifests may blank attribute
# names in the string pool, so resource IDs take priority over strings.
RES_ATTR_NAMES = {
    0x01010001: "label",
    0x01010003: "name",
    0x01010006: "permission",
    0x0101000E: "enabled",
    0x0101000F: "debuggable",
    0x01010010: "exported",
    0x0101001C: "priority",
    0x0101020C: "minSdkVersion",
    0x01010270: "targetSdkVersion",
    0x0101021B: "versionCode",
    0x0101021C: "versionName",
}

COMPONENT_TAGS = {
    "activity": "activities", "activity-alias": "activities",
    "service": "services", "receiver": "receivers", "provider": "providers",
}


class AXMLError(Exception):
    pass


def _read_string_pool(data, off):
    _type, header_size, chunk_size = struct.unpack_from("<HHI", data, off)
    count, _style_count, flags, strings_start, _styles_start = struct.unpack_from("<IIIII", data, off + 8)
    is_utf8 = bool(flags & 0x100)
    offsets = struct.unpack_from(f"<{count}I", data, off + header_size)
    base = off + strings_start
    strings = []
    for o in offsets:
        p = base + o
        if is_utf8:
            n = data[p]; p += 1
            if n & 0x80:
                n = ((n & 0x7F) << 8) | data[p]; p += 1
            blen = data[p]; p += 1
            if blen & 0x80:
                blen = ((blen & 0x7F) << 8) | data[p]; p += 1
            strings.append(data[p:p + blen].decode("utf-8", "replace"))
        else:
            n = struct.unpack_from("<H", data, p)[0]; p += 2
            if n & 0x8000:
                low = struct.unpack_from("<H", data, p)[0]; p += 2
                n = ((n & 0x7FFF) << 16) | low
            strings.append(data[p:p + n * 2].decode("utf-16-le", "replace"))
    return strings, chunk_size


def _value(strings, raw, dtype, val):
    if raw != NULL_REF and raw < len(strings):
        return strings[raw]
    if dtype == 0x03 and val < len(strings):
        return strings[val]
    if dtype == 0x12:
        return val != 0
    if dtype == 0x10:  # int dec (signed)
        return struct.unpack("<i", struct.pack("<I", val))[0]
    if dtype == 0x11:  # int hex
        return val
    if dtype == 0x01:
        return f"@0x{val:x}"
    return val


def parse_manifest(data):
    """Return dict with package, version, SDK, permissions and components."""
    if len(data) < 8 or struct.unpack_from("<H", data, 0)[0] != 0x0003:
        raise AXMLError("not binary XML (AXML)")
    total = min(struct.unpack_from("<I", data, 4)[0], len(data))

    out = {
        "package": None, "version_name": None, "version_code": None,
        "min_sdk": None, "target_sdk": None, "debuggable": None,
        "app_label": None, "has_launcher": False,
        "permissions": [], "uses_features": [],
        "activities": [], "services": [], "receivers": [], "providers": [],
        "components": [],
    }
    strings, res_ids = [], []
    stack, current = [], None          # current = component being read
    off = 8
    while off + 8 <= total:
        ctype, _hsize, csize = struct.unpack_from("<HHI", data, off)
        if csize < 8:
            break
        if ctype == CHUNK_STRING_POOL:
            strings, _ = _read_string_pool(data, off)
        elif ctype == CHUNK_RESOURCE_MAP:
            n = (csize - 8) // 4
            res_ids = list(struct.unpack_from(f"<{n}I", data, off + 8))
        elif ctype == CHUNK_START_ELEMENT:
            name_idx = struct.unpack_from("<I", data, off + 20)[0]
            attr_start, _asize, attr_count = struct.unpack_from("<HHH", data, off + 24)
            tag = strings[name_idx] if name_idx < len(strings) else ""
            attrs = {}
            ap = off + 16 + attr_start
            for _ in range(attr_count):
                _ns, a_name, raw, _sz, _r0, dtype, val = struct.unpack_from("<IIIHBBI", data, ap)
                ap += 20
                key = None
                if a_name < len(res_ids):
                    key = RES_ATTR_NAMES.get(res_ids[a_name])
                if key is None and a_name < len(strings):
                    key = strings[a_name]
                if key:
                    attrs[key] = _value(strings, raw, dtype, val)
            stack.append(tag)
            current = _apply(out, tag, attrs, stack, current)
        elif ctype == CHUNK_END_ELEMENT:
            if stack:
                closed = stack.pop()
                if closed in COMPONENT_TAGS:
                    current = None
        off += csize
    return out


def _apply(out, tag, a, stack, current):
    """Apply one element to the result; return the active component (for intent-filters)."""
    if tag == "manifest":
        out["package"] = a.get("package")
        out["version_name"] = a.get("versionName")
        out["version_code"] = a.get("versionCode")
    elif tag == "uses-sdk":
        out["min_sdk"] = a.get("minSdkVersion")
        out["target_sdk"] = a.get("targetSdkVersion")
    elif tag == "application":
        out["debuggable"] = a.get("debuggable")
        lbl = a.get("label")
        out["app_label"] = lbl if isinstance(lbl, str) else None
    elif tag in ("uses-permission", "uses-permission-sdk-23"):
        if a.get("name"):
            out["permissions"].append(a["name"])
    elif tag == "uses-feature":
        if a.get("name"):
            out["uses_features"].append(a["name"])
    elif tag in COMPONENT_TAGS and a.get("name"):
        out[COMPONENT_TAGS[tag]].append(a["name"])
        current = {
            "type": tag, "name": a["name"],
            "exported": a.get("exported"), "enabled": a.get("enabled"),
            "permission": a.get("permission") if isinstance(a.get("permission"), str) else None,
            "actions": [], "categories": [], "priority": None,
        }
        out["components"].append(current)
    elif tag == "action" and current is not None and a.get("name"):
        current["actions"].append(a["name"])
    elif tag == "category" and current is not None and a.get("name"):
        current["categories"].append(a["name"])
    elif tag == "intent-filter" and current is not None:
        pr = a.get("priority")
        if isinstance(pr, int):
            current["priority"] = max(pr, current["priority"] or pr)
    if tag == "category" and a.get("name") == "android.intent.category.LAUNCHER":
        out["has_launcher"] = True
    return current
