import json
import sqlite3
import time

DB_FILE = "cache.db"
TTL = 24 * 60 * 60  # 24 ghante tak result valid


def _connect():
    conn = sqlite3.connect(DB_FILE)
    conn.execute(
        "CREATE TABLE IF NOT EXISTS ip_cache ("
        "ip TEXT PRIMARY KEY, data TEXT, checked_at REAL)"
    )
    return conn


def get_cached(ip):
    """Cache me fresh result ho to dict do, warna None"""
    conn = _connect()
    row = conn.execute(
        "SELECT data, checked_at FROM ip_cache WHERE ip = ?", (ip,)
    ).fetchone()
    conn.close()

    if row and time.time() - row[1] < TTL:
        data = json.loads(row[0])
        # Purane cache entries me engine ke naam nahi hain, unhe miss maano
        if "malicious_engines" in data:
            return data
    return None


def save_cache(ip, result):
    """Result cache me save karo (errors save nahi karte)"""
    if "error" in result:
        return
    conn = _connect()
    conn.execute(
        "INSERT OR REPLACE INTO ip_cache VALUES (?, ?, ?)",
        (ip, json.dumps(result), time.time()),
    )
    conn.commit()
    conn.close()