import socket
import json
import time
import threading
from collections import deque

from cipher import xor_encrypt


class TCPSender:
    def __init__(self, ip: str, port: int, secret_key: str):
        self._ip         = ip
        self._port       = port
        self._key        = secret_key
        self._sock: socket.socket | None = None
        self._connected  = False
        self._queue: deque[bytes] = deque()
        self._stop       = threading.Event()

        self._connect()

        self._thread = threading.Thread(
            target=self._writer_loop,
            name="TCPWriterThread",
            daemon=True,
        )
        self._thread.start()


    def _connect(self) -> None:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(2.0)               
            s.connect((self._ip, self._port))
            s.settimeout(None)              
            self._sock      = s
            self._connected = True
            print(f"[TCP] Connected to {self._ip}:{self._port}")
        except Exception as exc:
            print(f"[TCP] Connection failed: {exc} ")
            self._connected = False

    def _writer_loop(self) -> None:
        while not self._stop.is_set() or self._queue:
            if not self._queue:
                time.sleep(0.0005)
                continue

            payload = self._queue.popleft()

            if not self._connected:
                continue                  

            try:
                self._sock.sendall(payload)
            except Exception as exc:
                print(f"[TCP] Send error: {exc}")
                self._connected = False


    def send(self, log_dict: dict) -> None:
        if not self._connected:
            return
        payload = xor_encrypt(json.dumps(log_dict), self._key)
        self._queue.append(payload)

    def close(self) -> None:
        self._stop.set()
        self._thread.join(timeout=10)
        if self._sock:
            try:
                self._sock.close()
            except Exception:
                pass
