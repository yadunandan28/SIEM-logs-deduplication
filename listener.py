import socket
import json

from cipher import xor_decrypt

LISTEN_IP   = "0.0.0.0"
LISTEN_PORT = 5009
SECRET_KEY  = "my_secure_key"


def handle_connection(conn: socket.socket, addr: tuple) -> None:
    print(f"[TCP] Connected: {addr}")

    byte_buffer = b""
    received    = 0

    while True:
        data = conn.recv(16384)
        if not data:
            break

        byte_buffer += data

        while b"\n" in byte_buffer:
            line_bytes, byte_buffer = byte_buffer.split(b"\n", 1)

            if not line_bytes.strip():
                continue

            decrypted = xor_decrypt(line_bytes, SECRET_KEY)

            if decrypted.startswith("DECRYPT_ERROR"):
                print(f"[ERR] {decrypted}")
                continue

            try:
                log = json.loads(decrypted.strip())
                received += 1

                if received % 500 == 0:
                    print(
                        f"[LOG] [{received:>7,}] "
                        f"{log.get('src_ip', '?'):>15}  →  "
                        f"[{log.get('status', '?')}]"
                    )

            except json.JSONDecodeError as exc:
                print(f"[ERR] JSON parse error: {exc}  |  raw: {decrypted[:80]!r}")
            except Exception as exc:
                print(f"[ERR] Unexpected: {exc}")

    print(f"\n[TCP] Connection closed. Total logs received: {received:,}")


def start_listener() -> None:
    print(f"[TCP] Listener on {LISTEN_IP}:{LISTEN_PORT}")

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((LISTEN_IP, LISTEN_PORT))
        srv.listen(5)
        print("[TCP] Waiting for connections...")

        while True:
            conn, addr = srv.accept()
            with conn:
                handle_connection(conn, addr)
            print("[TCP] Ready for next connection.")


if __name__ == "__main__":
    try:
        start_listener()
    except KeyboardInterrupt:
        print("\n[TCP] Listener stopped.")
