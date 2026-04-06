import psycopg2
import psycopg2.pool
from psycopg2.extras import execute_values


class PGWriter:
    def __init__(self, postgres_config: dict, worker_threads: int):
        self._pool = psycopg2.pool.ThreadedConnectionPool(
            minconn=2,
            maxconn=worker_threads,
            **postgres_config,
        )

    def flush(self, rows: list[tuple]) -> None:
        if not rows:
            return

        conn = self._pool.getconn()
        try:
            conn.autocommit = False
            with conn.cursor() as cur:
                execute_values(
                    cur,
                    """
                    INSERT INTO udp_traffic
                        (src_ip, dst_ip, protocol, dst_port,
                         timestamp, status, fingerprint)
                    VALUES %s
                    """,
                    rows,
                )
            conn.commit()
        except Exception as exc:
            conn.rollback()
            print(f"[PG] Insert error: {exc}")
        finally:
            self._pool.putconn(conn)

    def close(self) -> None:
        self._pool.closeall()
