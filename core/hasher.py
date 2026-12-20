import hashlib
def compute_hashes(raw_data):
    return {
        "md5": hashlib.md5(raw_data).hexdigest(),
        "sha1": hashlib.sha1(raw_data).hexdigest(),
        "sha256": hashlib.sha256(raw_data).hexdigest()
    }
