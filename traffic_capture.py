import time
import sys
import json
import redis
import threading
import signal
from concurrent.futures import ThreadPoolExecutor, as_completed
from collections import deque

from scapy.all import sniff, IP, IPv6, UDP

from config_local import (
    REDIS_CONFIG, POSTGRES_CONFIG,
    BUFFER_SIZE, REDIS_PIPE_BATCH,
    LONG_TERM_TTL, TCP_TARGET_IP, TCP_TARGET_PORT,
    SECRET_KEY, WORKER_THREADS,
    CAPTURE_INTERFACE, CAPTURE_FILTER, SCAPY_STORE,
)
from fingerprint import make_fingerprint
from tcp_sender  import TCPSender
from pg_writer   import PGWriter

class ProductionPipeline:
    def __init__(self):
        self._redis    = redis.Redis(**REDIS_CONFIG)
        self._tcp      = TCPSender(TCP_TARGET_IP, TCP_TARGET_PORT, SECRET_KEY)
        self._pg       = PGWriter(POSTGRES_CONFIG, WORKER_THREADS)
        self._executor = ThreadPoolExecutor(max_workers=WORKER_THREADS)

        self._lock      = threading.Lock()
        self._chunk:     list[dict]  = []
        self._pg_buffer: list[tuple] = []
        self._futures:   deque       = deque()

        self.allowed       = 0
        self.denied_local  = 0
        self.denied_redis  = 0
        self.total_seen    = 0

        self._local_seen: set[str] = set()
        self._local_seen_lock = threading.Lock()
        self._start_time = time.time()

        self._stop_event = threading.Event()
        self._flush_thread = threading.Thread(
            target=self._local_set_flush_loop,
            name="LocalSetFlusher",
            daemon=True,
        )
        self._flush_thread.start()

        self._stats_thread = threading.Thread(
            target=self._stats_loop,
            name="StatsPrinter",
            daemon=True,
        )
        self._stats_thread.start()

    def _local_set_flush_loop(self):
        while not self._stop_event.is_set():
            self._stop_event.wait(timeout=60)
            with self._local_seen_lock:
                cleared = len(self._local_seen)
                self._local_seen.clear()
            if cleared:
                print(f"\n[LOCAL] Cleared {cleared:,} keys from local set")

    def _stats_loop(self):
        while not self._stop_event.is_set():
            self._stop_event.wait(timeout=5)
            elapsed = time.time() - self._start_time
            total   = self.allowed + self.denied_local + self.denied_redis
            rate    = total / elapsed if elapsed > 0 else 0
            sys.stdout.write(
                f"\r[{elapsed:>7.0f}s]  "
                f"total={total:>8,}  "
                f"allowed={self.allowed:>7,}  "
                f"denied_local={self.denied_local:>6,}  "
                f"denied_redis={self.denied_redis:>6,}  "
                f"rate={rate:>7,.0f} pkt/s"
            )
            sys.stdout.flush()

    def packet_callback(self, pkt):
        if not pkt.haslayer(UDP):
            return

        if pkt.haslayer(IP):
            src_ip = pkt[IP].src
            dst_ip = pkt[IP].dst
        elif pkt.haslayer(IPv6):
            src_ip = pkt[IPv6].src
            dst_ip = pkt[IPv6].dst
        else:
            return

        udp      = pkt[UDP]
        dst_port = int(udp.dport)
        protocol = "UDP"

        ts = time.strftime(
            "%Y-%m-%d %H:%M:%S",
            time.localtime(float(pkt.time))
        )

        fp = make_fingerprint(src_ip, dst_ip, protocol, dst_port)

        with self._local_seen_lock:
            if fp in self._local_seen:
                self.denied_local += 1
                self._queue_pg_row(
                    src_ip, dst_ip, protocol, dst_port, ts, "DENIED", fp
                )
                return
            self._local_seen.add(fp)

        entry = {
            "src_ip":   src_ip,
            "dst_ip":   dst_ip,
            "protocol": protocol,
            "dst_port": dst_port,
            "timestamp": ts,
            "fingerprint": fp,
        }

        with self._lock:
            self._chunk.append(entry)
            self.total_seen += 1
            if len(self._chunk) >= REDIS_PIPE_BATCH:
                chunk_copy    = self._chunk[:]
                self._chunk   = []
                self._executor.submit(self._process_chunk, chunk_copy)

    def _process_chunk(self, chunk: list[dict]):
        pipe = self._redis.pipeline(transaction=False)
        for entry in chunk:
            pipe.set(entry["fingerprint"], b"1", nx=True, ex=LONG_TERM_TTL)

        try:
            results = pipe.execute()
        except Exception as e:
            print(f"\n[Redis] Pipeline error: {e}")
            return

        for entry, is_new in zip(chunk, results):
            status = "ALLOWED" if is_new else "DENIED"

            if is_new:
                self.allowed += 1
                log_dict = {
                    "src_ip":       entry["src_ip"],
                    "dst_ip":       entry["dst_ip"],
                    "protocol":     entry["protocol"],
                    "dst_port":     entry["dst_port"],
                    "timestamp":    entry["timestamp"],
                    "status":       status,
                    "processed_at": time.time(),
                }
                self._tcp.send(log_dict)
            else:
                self.denied_redis += 1

            self._queue_pg_row(
                entry["src_ip"],
                entry["dst_ip"],
                entry["protocol"],
                entry["dst_port"],
                entry["timestamp"],
                status,
                entry["fingerprint"],
            )

    def _queue_pg_row(self, src_ip, dst_ip, protocol, dst_port, ts, status, fp):
        row = (src_ip, dst_ip, protocol, dst_port, ts, status, fp)
        with self._lock:
            self._pg_buffer.append(row)
            if len(self._pg_buffer) >= BUFFER_SIZE:
                batch_copy   = self._pg_buffer[:]
                self._pg_buffer = []
                self._futures.append(
                    self._executor.submit(self._pg.flush, batch_copy)
                )

    def flush_all(self):
        with self._lock:
            if self._chunk:
                self._process_chunk(self._chunk)
                self._chunk = []

        with self._lock:
            if self._pg_buffer:
                self._pg.flush(self._pg_buffer)
                self._pg_buffer = []

        print("\n[SHUTDOWN] Draining background writes...")
        for f in as_completed(list(self._futures)):
            try:
                f.result()
            except Exception as e:
                print(f"[Worker] error: {e}")

        self._stop_event.set()
        self._tcp.close()
        self._pg.close()
        self._executor.shutdown(wait=True)

        elapsed = time.time() - self._start_time
        total   = self.allowed + self.denied_local + self.denied_redis
        print(f"\n{'─'*50}")
        print(f"  Capture summary")
        print(f"{'─'*50}")
        print(f"  runtime        : {elapsed:.1f}s")
        print(f"  total packets  : {total:,}")
        print(f"  allowed        : {self.allowed:,}")
        print(f"  denied (local) : {self.denied_local:,}")
        print(f"  denied (redis) : {self.denied_redis:,}")
        print(f"  avg rate       : {total/elapsed:,.0f} pkt/s")
        print(f"{'─'*50}")


def run_capture():
    print(f"[CAPTURE] Interface : {CAPTURE_INTERFACE}")
    print(f"[CAPTURE] BPF filter: {CAPTURE_FILTER}")
    print(f"[CAPTURE] Press Ctrl+C to stop.\n")

    pipeline = ProductionPipeline()

    def handle_shutdown(sig, frame):
        print("\n[CAPTURE] Stopping...")
        pipeline.flush_all()
        sys.exit(0)

    signal.signal(signal.SIGINT,  handle_shutdown)
    signal.signal(signal.SIGTERM, handle_shutdown)

    sniff(
        iface=CAPTURE_INTERFACE,
        filter=CAPTURE_FILTER,
        prn=pipeline.packet_callback,
        store=SCAPY_STORE,
    )
