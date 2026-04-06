import sys
import time
import redis
from faker import Faker
from concurrent.futures import ThreadPoolExecutor, as_completed
from collections import deque

from config_local import (
    REDIS_CONFIG, POSTGRES_CONFIG,
    TOTAL_LOGS, BUFFER_SIZE, REDIS_PIPE_BATCH,
    LONG_TERM_TTL, TCP_TARGET_IP, TCP_TARGET_PORT,
    SECRET_KEY, WORKER_THREADS,
)
from fingerprint import make_fingerprint
from tcp_sender  import TCPSender
from pg_writer   import PGWriter


def run_simulation() -> None:
    fake         = Faker()
    redis_client = redis.Redis(**REDIS_CONFIG)
    tcp          = TCPSender(TCP_TARGET_IP, TCP_TARGET_PORT, SECRET_KEY)
    pg           = PGWriter(POSTGRES_CONFIG, WORKER_THREADS)
    executor     = ThreadPoolExecutor(max_workers=WORKER_THREADS)

    allowed = denied = 0
    start   = time.time()

    local_seen: set[str] = set()

    pg_buffer: list[tuple] = []
    futures: deque = deque()

    print(
        f"[SIM] Starting — {TOTAL_LOGS:,} logs  |  "
        f"redis_batch={REDIS_PIPE_BATCH}  |  pg_flush={BUFFER_SIZE}"
    )

    def process_chunk(chunk: list[dict]) -> None:
        nonlocal allowed, denied, pg_buffer

        pipe = redis_client.pipeline(transaction=False)
        for entry in chunk:
            pipe.set(entry["fingerprint"], b"1", nx=True, ex=LONG_TERM_TTL)
        results = pipe.execute()       

        for entry, is_new in zip(chunk, results):
            status = "ALLOWED" if is_new else "DENIED"

            if is_new:
                allowed += 1
                log_dict = {
                    "src_ip":       entry["src_ip"],
                    "dst_ip":       entry["dst_ip"],
                    "protocol":     entry["protocol"],
                    "dst_port":     entry["dst_port"],
                    "timestamp":    entry["timestamp"],
                    "status":       status,
                    "processed_at": time.time(),
                }
                tcp.send(log_dict)
            else:
                denied += 1

            pg_buffer.append((
                entry["src_ip"],
                entry["dst_ip"],
                entry["protocol"],
                entry["dst_port"],
                entry["timestamp"],
                status,
                entry["fingerprint"],
            ))

            if len(pg_buffer) >= BUFFER_SIZE:
                batch_copy = pg_buffer[:]
                pg_buffer  = []
                futures.append(executor.submit(pg.flush, batch_copy))

    chunk: list[dict] = []

    for i in range(1, TOTAL_LOGS + 1):

        if i % 10 == 0:
            src_ip   = "192.168.1.1"
            dst_port = 443
            ts       = "2023-10-27 10:00:00"
        else:
            src_ip   = fake.ipv4()
            dst_port = fake.random_int(min=1, max=65535)
            ts       = fake.date_time_this_month().strftime("%Y-%m-%d %H:%M:%S")

        fp = make_fingerprint(src_ip, "10.0.0.1", "UDP", dst_port)

        if len(local_seen) > 100000:
            local_seen.clear()

        if fp in local_seen:
            denied += 1
            pg_buffer.append((src_ip, "10.0.0.1", "UDP", dst_port, ts, "DENIED", fp))
            if len(pg_buffer) >= BUFFER_SIZE:
                batch_copy = pg_buffer[:]
                pg_buffer  = []
                futures.append(executor.submit(pg.flush, batch_copy))
            continue

        local_seen.add(fp)

        chunk.append({
            "src_ip":      src_ip,
            "dst_ip":      "10.0.0.1",
            "protocol":    "UDP",
            "dst_port":    dst_port,
            "timestamp":   ts,
            "fingerprint": fp,
        })

        if len(chunk) >= REDIS_PIPE_BATCH:
            process_chunk(chunk)
            chunk = []

        if i % 5000 == 0:
            sys.stdout.write(
                f"\r[{i:>7,}/{TOTAL_LOGS:,}]  "
                f"Allowed: {allowed:>7,}  "
                f"Denied: {denied:>7,}  "
                f"Elapsed: {time.time() - start:.1f}s"
            )
            sys.stdout.flush()

    if chunk:
        process_chunk(chunk)
    if pg_buffer:
        pg.flush(pg_buffer)

    print("\n[SIM] Waiting for background Postgres writes...")
    for f in as_completed(futures):
        try:
            f.result()
        except Exception as exc:
            print(f"[Worker] error: {exc}")

    elapsed = time.time() - start
    print(f"\n[SIM] Done in {elapsed:.2f}s")
    print(f"   Allowed    : {allowed:,}")
    print(f"   Denied     : {denied:,}")
    print(f"   Total      : {allowed + denied:,}")
    print(f"   Throughput : {TOTAL_LOGS / elapsed:,.0f} logs/sec")

    executor.shutdown(wait=False)
    tcp.close()
    pg.close()
