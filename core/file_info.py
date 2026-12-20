import os
from core.hasher import compute_hashes
from core.entropy import shannon_entropy

def get_file_info(filepath, raw_data, is_apk=False):
    # APK is a binary zip; decoding it to text is pointless and wastes memory.
    text = "" if is_apk else raw_data.decode('utf-8', errors='ignore')
    ext = os.path.splitext(filepath)[1].lower()

    if is_apk or ext == ".apk": ftype = "Android Package"
    elif ext == ".py": ftype = "Python Script"
    elif ext == ".php": ftype = "PHP Script"
    elif ext == ".js": ftype = "JavaScript"
    elif ext == ".sh": ftype = "Shell Script"
    elif raw_data.startswith(b"MZ"): ftype = "Windows Executable (PE)"
    elif raw_data.startswith(b"\x7fELF"): ftype = "Linux Executable (ELF)"
    else: ftype = "Unknown"

    return {
        "name": os.path.basename(filepath),
        "size": len(raw_data),
        "lines": len(text.splitlines()) if text else 0,
        "type": ftype,
        "magic": " ".join([f"{b:02x}" for b in raw_data[:8]]),
        "entropy": shannon_entropy(raw_data),
        "hashes": compute_hashes(raw_data),
        "text": text
    }
