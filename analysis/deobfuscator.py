import re
import base64
import binascii
import codecs
import zlib

def is_valid_code(s):
    if not s: return False
    # Require at least one code keyword
    keywords = ["import", "eval", "exec", "system", "http", "<?php", "def ", "class ", "function", "var ", "const ", "let "]
    if not any(k in s for k in keywords):
        return False
    # Require mostly printable output
    printable = sum(1 for c in s if 32 <= ord(c) <= 126 or c in '\n\r\t')
    return (printable / len(s)) > 0.9

def extract_and_decode(text):
    decoded_results = {"base64": [], "hex": [], "rot13": [], "gzip": []}

    candidates = re.findall(r'[\'"]([a-zA-Z0-9+/=]{20,})[\'"]', text)
    for b64_str in candidates:
        try:
            pad = len(b64_str) % 4
            if pad: b64_str += "=" * (4 - pad)
            decoded = base64.b64decode(b64_str).decode('utf-8', errors='ignore')
            if is_valid_code(decoded):
                decoded_results["base64"].append(decoded)
                if "gzinflate" in decoded:
                    try:
                        inner = re.search(r'base64_decode\s*\(\s*[\'"]([a-zA-Z0-9+/=]+)[\'"]', decoded)
                        if inner:
                            raw_gz = base64.b64decode(inner.group(1))
                            inflated = zlib.decompress(raw_gz, -15).decode('utf-8', errors='ignore')
                            if is_valid_code(inflated):
                                decoded_results["gzip"].append(inflated)
                    except: pass
        except: pass

    hex_candidates = re.findall(r'[\'"]([a-fA-F0-9]{20,})[\'"]', text)
    for hex_str in hex_candidates:
        try:
            decoded = binascii.unhexlify(hex_str).decode('utf-8', errors='ignore')
            if is_valid_code(decoded):
                decoded_results["hex"].append(decoded)
        except: pass

    return decoded_results
