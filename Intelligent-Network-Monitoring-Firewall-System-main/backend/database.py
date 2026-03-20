# Database connection setup
import sqlite3
from datetime import datetime

DB_NAME = "firewall_logs.db"

def init_db():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            time TEXT,
            event TEXT,
            message TEXT
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS blocked_ips (
            ip TEXT PRIMARY KEY,
            time TEXT,
            country TEXT,
            city TEXT,
            lat REAL,
            lon REAL
        )
    """)
    conn.commit()
    conn.close()

def log_event(event, message):
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    cursor.execute("INSERT INTO logs (time, event, message) VALUES (?, ?, ?)",
                   (timestamp, event, message))
    conn.commit()
    conn.close()

def block_ip_db(ip, geo=None):
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    if geo:
        cursor.execute("INSERT OR REPLACE INTO blocked_ips (ip, time, country, city, lat, lon) VALUES (?, ?, ?, ?, ?, ?)",
                       (ip, timestamp, geo.get("country"), geo.get("city"), geo.get("lat"), geo.get("lon")))
    else:
        cursor.execute("INSERT OR IGNORE INTO blocked_ips (ip, time) VALUES (?, ?)", (ip, timestamp))
    conn.commit()
    conn.close()

def unblock_ip_db(ip):
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("DELETE FROM blocked_ips WHERE ip = ?", (ip,))
    conn.commit()
    conn.close()

def get_blocked_ips():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("SELECT ip FROM blocked_ips")
    rows = cursor.fetchall()
    conn.close()
    return [r[0] for r in rows]

def get_recent_attacks(limit=100):
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("SELECT ip, country, lat, lon FROM blocked_ips WHERE lat != 0 ORDER BY time DESC LIMIT ?", (limit,))
    rows = cursor.fetchall()
    conn.close()
    return [{"ip": r[0], "country": r[1], "lat": r[2], "lon": r[3]} for r in rows]