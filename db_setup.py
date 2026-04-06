import psycopg2
from psycopg2 import sql
from config_local import POSTGRES_CONFIG


def create_database() -> None:
    conn = psycopg2.connect(
        host=POSTGRES_CONFIG["host"],
        port=POSTGRES_CONFIG["port"],
        dbname="postgres",              
        user=POSTGRES_CONFIG["user"],
        password=POSTGRES_CONFIG["password"],
    )
    conn.autocommit = True

    with conn.cursor() as cur:
        cur.execute(
            "SELECT 1 FROM pg_database WHERE datname = %s",
            (POSTGRES_CONFIG["dbname"],),
        )
        if cur.fetchone():
            print(f"[DB] Database '{POSTGRES_CONFIG['dbname']}' already exists.")
        else:
            cur.execute(
                sql.SQL("CREATE DATABASE {}").format(
                    sql.Identifier(POSTGRES_CONFIG["dbname"])
                )
            )
            print(f"[DB] Database '{POSTGRES_CONFIG['dbname']}' created.")

    conn.close()


def create_table() -> None:
    conn = psycopg2.connect(**POSTGRES_CONFIG)

    with conn.cursor() as cur:
        cur.execute("""
            CREATE TABLE IF NOT EXISTS udp_traffic (
                id          SERIAL       PRIMARY KEY,
                src_ip      VARCHAR(45)  NOT NULL,
                dst_ip      VARCHAR(45)  NOT NULL,
                protocol    VARCHAR(10)  NOT NULL  DEFAULT 'UDP',
                dst_port    INTEGER      NOT NULL,
                timestamp   TIMESTAMP    NOT NULL,
                status      VARCHAR(10)  NOT NULL,
                fingerprint VARCHAR(64)  NOT NULL,
                created_at  TIMESTAMP    DEFAULT NOW()
            );

            CREATE INDEX IF NOT EXISTS idx_fingerprint
                ON udp_traffic (fingerprint);

            CREATE INDEX IF NOT EXISTS idx_timestamp
                ON udp_traffic (timestamp);
        """)
    conn.commit()
    conn.close()
    print("[DB] Table 'udp_traffic' is ready.")


if __name__ == "__main__":
    create_database()
    create_table()
    print("[DB] Setup complete.")
