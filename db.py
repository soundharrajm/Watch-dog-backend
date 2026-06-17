"""
SQLite database layer.
Tables: stream_events, alerts
Upgrades to PostgreSQL by swapping DATABASE_URL in .env
"""
import os, sqlite3, json
from datetime import datetime
from contextlib import contextmanager

DATABASE_URL = os.getenv("DATABASE_URL", "watchdog.db")

SCHEMA = """
CREATE TABLE IF NOT EXISTS stream_events (
    id          TEXT PRIMARY KEY,
    timestamp   TEXT NOT NULL,
    source      TEXT DEFAULT 'direct',
    log_source  TEXT DEFAULT '',
    token       TEXT DEFAULT '',
    ip          TEXT DEFAULT '',
    user_agent  TEXT DEFAULT '',
    asset       TEXT DEFAULT '',
    geo         TEXT DEFAULT '',
    registered_country TEXT DEFAULT '',
    token_expired INTEGER DEFAULT 0,
    stream_type TEXT DEFAULT 'HLS',
    raw_log     TEXT DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS alerts (
    id          TEXT PRIMARY KEY,
    timestamp   TEXT NOT NULL,
    severity    TEXT NOT NULL,
    rule        TEXT NOT NULL,
    title       TEXT NOT NULL,
    detail      TEXT DEFAULT '',
    token       TEXT DEFAULT '',
    ip          TEXT DEFAULT '',
    user_agent  TEXT DEFAULT '',
    asset       TEXT DEFAULT '',
    stream_type TEXT DEFAULT '',
    resolved    INTEGER DEFAULT 0,
    resolved_at TEXT DEFAULT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_token     ON stream_events(token);
CREATE INDEX IF NOT EXISTS idx_events_ip        ON stream_events(ip);
CREATE INDEX IF NOT EXISTS idx_events_timestamp ON stream_events(timestamp);
CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp);
CREATE INDEX IF NOT EXISTS idx_alerts_severity  ON alerts(severity);
CREATE INDEX IF NOT EXISTS idx_alerts_resolved  ON alerts(resolved);
"""

def init_db():
    with get_conn() as conn:
        conn.executescript(SCHEMA)

@contextmanager
def get_conn():
    conn = sqlite3.connect(DATABASE_URL)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

def insert_event(event: dict):
    with get_conn() as conn:
        conn.execute("""
            INSERT OR IGNORE INTO stream_events
            (id, timestamp, source, log_source, token, ip, user_agent,
             asset, geo, registered_country, token_expired, stream_type, raw_log)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
        """, (
            event.get("id",""),
            event.get("timestamp",""),
            event.get("source","direct"),
            event.get("log_source",""),
            event.get("token",""),
            event.get("ip",""),
            event.get("user_agent",""),
            event.get("asset",""),
            event.get("geo",""),
            event.get("registered_country",""),
            1 if event.get("token_expired") else 0,
            event.get("stream_type","HLS"),
            json.dumps(event.get("raw_log",{})),
        ))

def insert_alert(alert: dict):
    with get_conn() as conn:
        conn.execute("""
            INSERT OR IGNORE INTO alerts
            (id, timestamp, severity, rule, title, detail,
             token, ip, user_agent, asset, stream_type, resolved)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
        """, (
            alert.get("id",""),
            alert.get("timestamp",""),
            alert.get("severity","medium"),
            alert.get("rule",""),
            alert.get("title",""),
            alert.get("detail",""),
            alert.get("token",""),
            alert.get("ip",""),
            alert.get("user_agent",""),
            alert.get("asset",""),
            alert.get("stream_type",""),
            0,
        ))

def resolve_alert(alert_id: str) -> bool:
    with get_conn() as conn:
        cur = conn.execute(
            "UPDATE alerts SET resolved=1, resolved_at=? WHERE id=?",
            (datetime.utcnow().isoformat(), alert_id)
        )
        return cur.rowcount > 0

def clear_alerts():
    with get_conn() as conn:
        conn.execute("DELETE FROM alerts")

def reset_all():
    with get_conn() as conn:
        conn.execute("DELETE FROM stream_events")
        conn.execute("DELETE FROM alerts")

def fetch_events(limit=100, offset=0) -> list:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM stream_events ORDER BY timestamp DESC LIMIT ? OFFSET ?",
            (limit, offset)
        ).fetchall()
        return [dict(r) for r in rows]

def fetch_alerts(severity=None, resolved=None, limit=200) -> list:
    with get_conn() as conn:
        q = "SELECT * FROM alerts WHERE 1=1"
        params = []
        if severity:
            q += " AND severity=?"; params.append(severity)
        if resolved is not None:
            q += " AND resolved=?"; params.append(1 if resolved else 0)
        q += " ORDER BY timestamp DESC LIMIT ?"
        params.append(limit)
        rows = conn.execute(q, params).fetchall()
        return [dict(r) for r in rows]

def fetch_summary() -> dict:
    with get_conn() as conn:
        total_events = conn.execute("SELECT COUNT(*) FROM stream_events").fetchone()[0]
        unique_tokens = conn.execute("SELECT COUNT(DISTINCT token) FROM stream_events WHERE token!=''").fetchone()[0]
        unique_ips    = conn.execute("SELECT COUNT(DISTINCT ip) FROM stream_events WHERE ip!=''").fetchone()[0]
        total_alerts  = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
        critical      = conn.execute("SELECT COUNT(*) FROM alerts WHERE severity='critical'").fetchone()[0]
        high          = conn.execute("SELECT COUNT(*) FROM alerts WHERE severity='high'").fetchone()[0]
        medium        = conn.execute("SELECT COUNT(*) FROM alerts WHERE severity='medium'").fetchone()[0]
        hls           = conn.execute("SELECT COUNT(*) FROM stream_events WHERE stream_type='HLS'").fetchone()[0]
        dash          = conn.execute("SELECT COUNT(*) FROM stream_events WHERE stream_type='DASH'").fetchone()[0]
        gcp           = conn.execute("SELECT COUNT(*) FROM stream_events WHERE source='gcp'").fetchone()[0]

        # Suspicious tokens: tokens appearing from >2 IPs
        rows = conn.execute("""
            SELECT token, COUNT(DISTINCT ip) as ip_count
            FROM stream_events WHERE token!=''
            GROUP BY token HAVING ip_count > 2
        """).fetchall()
        suspicious_tokens = len(rows)

        return {
            "total_events"      : total_events,
            "unique_tokens"     : unique_tokens,
            "unique_ips"        : unique_ips,
            "suspicious_tokens" : suspicious_tokens,
            "total_alerts"      : total_alerts,
            "critical_alerts"   : critical,
            "high_alerts"       : high,
            "medium_alerts"     : medium,
            "hls_events"        : hls,
            "dash_events"       : dash,
            "gcp_events"        : gcp,
        }

def recent_token_ips(token: str, seconds: int = 300) -> list:
    """Return distinct IPs that used this token in the last N seconds."""
    from datetime import timedelta
    cutoff = (datetime.utcnow() - timedelta(seconds=seconds)).isoformat()
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT DISTINCT ip FROM stream_events WHERE token=? AND timestamp>? AND ip!=''",
            (token, cutoff)
        ).fetchall()
        return [r["ip"] for r in rows]

def recent_ip_tokens(ip: str, seconds: int = 30) -> list:
    """Return distinct tokens used by this IP in the last N seconds."""
    from datetime import timedelta
    cutoff = (datetime.utcnow() - timedelta(seconds=seconds)).isoformat()
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT DISTINCT token FROM stream_events WHERE ip=? AND timestamp>? AND token!=''",
            (ip, cutoff)
        ).fetchall()
        return [r["token"] for r in rows]

def alert_exists(rule: str, token: str, seconds: int = 60) -> bool:
    """Check if same rule+token alert exists within window (dedup)."""
    from datetime import timedelta
    cutoff = (datetime.utcnow() - timedelta(seconds=seconds)).isoformat()
    with get_conn() as conn:
        count = conn.execute(
            "SELECT COUNT(*) FROM alerts WHERE rule=? AND token=? AND timestamp>?",
            (rule, token, cutoff)
        ).fetchone()[0]
        return count > 0
