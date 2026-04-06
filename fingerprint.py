import hashlib


def make_fingerprint(src_ip: str, dst_ip: str, protocol: str, dst_port: int) -> str:
    raw = f"{src_ip}|{dst_ip}|{protocol}|{dst_port}"
    return hashlib.sha256(raw.encode()).hexdigest()