import base64

def xor_encrypt(data: str, key: str) -> bytes:
    key_b  = key.encode("utf-8")
    data_b = data.encode("utf-8")
    xor_bytes = bytes([b ^ key_b[i % len(key_b)] for i, b in enumerate(data_b)])
    return base64.b64encode(xor_bytes) + b"\n"


def xor_decrypt(b64_data: bytes, key: str) -> str:
    try:
        missing = len(b64_data) % 4
        if missing:
            b64_data += b"=" * (4 - missing)

        cipher_bytes = base64.b64decode(b64_data)

        key_b = key.encode("utf-8")
        klen  = len(key_b)
        return bytes(
            [b ^ key_b[i % klen] for i, b in enumerate(cipher_bytes)]
        ).decode("utf-8", errors="replace")

    except Exception as exc:
        return f"DECRYPT_ERROR: {exc}"
