import os

REDIS_CONFIG = {
     "host":             os.getenv("REDIS_HOST", "redis"),
     "port":             int(os.getenv("REDIS_PORT", 6379)),
     "db":               0,
     "decode_responses": False,
}

POSTGRES_CONFIG = {
     "host":     os.getenv("POSTGRES_HOST",     "postgres"),
     "port":     int(os.getenv("POSTGRES_PORT", 5432)),
     "dbname":   os.getenv("POSTGRES_DB",       "udp_logs"),
     "user":     os.getenv("POSTGRES_USER",     "postgres"),
     "password": os.getenv("POSTGRES_PASSWORD", "postgres"),
}

LONG_TERM_TTL = 2592000

BUFFER_SIZE      = 50
REDIS_PIPE_BATCH = 200

TCP_TARGET_IP   = os.getenv("TCP_TARGET_IP",   "listener")
TCP_TARGET_PORT = int(os.getenv("TCP_TARGET_PORT", 5009))
SECRET_KEY      = os.getenv("SECRET_KEY",      "my_secure_key")

TOTAL_LOGS = int(os.getenv("TOTAL_LOGS", 300_000))

WORKER_THREADS = int(os.getenv("WORKER_THREADS", 8))

CAPTURE_INTERFACE = os.getenv("CAPTURE_INTERFACE", "any")
CAPTURE_FILTER    = os.getenv("CAPTURE_FILTER",    "udp")
SCAPY_STORE       = 0



"""REDIS_CONFIG = {
    "host":             "localhost",
    "port":             6379,
    "db":               0,
    "decode_responses": False,   
}


POSTGRES_CONFIG = {
    "host":     "localhost",
    "port":     5433,
    "dbname":   "udp_logs",
    "user":     "postgres",
    "password": "postgres",
}

LONG_TERM_TTL = 2592000       # 30 days 

TOTAL_LOGS       = 300_000     
BUFFER_SIZE      = 50           
REDIS_PIPE_BATCH = 200         

TCP_TARGET_IP   = "10.31.1.30"

TCP_TARGET_PORT = 5009
SECRET_KEY      = "my_secure_key"

WORKER_THREADS = 8"""