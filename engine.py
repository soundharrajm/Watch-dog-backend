"""
Detection engine.
Runs 5 piracy detection rules on every normalised event.
Writes alerts to DB and broadcasts via WebSocket manager.
"""
import uuid
from datetime import datetime
import db

MAX_CONCURRENT_IPS  = 2
MAX_TOKENS_PER_IP   = 5
SUSPICIOUS_AGENTS   = [
    "vlc", "ffmpeg", "curl", "python", "wget",
    "aria2", "mpv", "streamlink", "youtube-dl",
    "yt-dlp", "hlsdump", "get_iplayer", "mediaplayer",
]

# WebSocket broadcast callback — injected by main.py at startup
_broadcast = None

def set_broadcast(fn):
    global _broadcast
    _broadcast = fn

async def _notify(alert: dict):
    if _broadcast:
        try:
            await _broadcast(alert)
        except Exception:
            pass

async def run_detection(event: dict):
    """Run all detection rules. Async so we can broadcast alerts."""
    token = event.get("token","")
    ip    = event.get("ip","")

    # Rule 1 — Concurrent IPs on same token
    ips = db.recent_token_ips(token, seconds=300)
    if len(ips) > MAX_CONCURRENT_IPS:
        await _alert(
            severity    = "critical",
            rule        = "concurrent_ip",
            title       = f"Token used from {len(ips)} IPs simultaneously",
            detail      = f"Token {token[:20]}... seen from: {', '.join(sorted(ips))}",
            event       = event,
        )

    # Rule 2 — Suspicious user-agent
    ua = (event.get("user_agent","") or "").lower()
    matched = next((a for a in SUSPICIOUS_AGENTS if a in ua), None)
    if matched:
        await _alert(
            severity    = "high",
            rule        = "suspicious_agent",
            title       = f"Piracy tool detected: {matched.upper()}",
            detail      = f"UA: {event.get('user_agent','')} from IP {ip}",
            event       = event,
        )

    # Rule 3 — Geo mismatch
    reg = (event.get("registered_country","") or "").upper()
    geo = (event.get("geo","") or "").upper()
    if reg and geo and reg != geo:
        await _alert(
            severity    = "medium",
            rule        = "geo_mismatch",
            title       = f"Geo mismatch — registered: {reg}, access: {geo}",
            detail      = f"User registered in {reg} but stream accessed from {geo}",
            event       = event,
        )

    # Rule 4 — Expired token
    if event.get("token_expired"):
        await _alert(
            severity    = "high",
            rule        = "expired_token",
            title       = "Expired DRM token reused",
            detail      = f"Token {token[:20]}... presented after expiry from {ip}",
            event       = event,
        )

    # Rule 5 — Token spray (one IP, many tokens in 30s)
    tokens = db.recent_ip_tokens(ip, seconds=30)
    if len(tokens) > MAX_TOKENS_PER_IP:
        await _alert(
            severity    = "high",
            rule        = "token_spray",
            title       = f"Token spray — {len(tokens)} tokens from {ip} in 30s",
            detail      = f"IP {ip} is rapidly cycling through DRM tokens",
            event       = event,
        )

async def _alert(severity: str, rule: str, title: str, detail: str, event: dict):
    token = event.get("token","")
    # Dedup — suppress if same rule+token within 60s
    if db.alert_exists(rule, token, seconds=60):
        return

    alert = {
        "id"         : str(uuid.uuid4())[:8],
        "timestamp"  : datetime.utcnow().isoformat(),
        "severity"   : severity,
        "rule"       : rule,
        "title"      : title,
        "detail"     : detail,
        "token"      : token,
        "ip"         : event.get("ip",""),
        "user_agent" : event.get("user_agent",""),
        "asset"      : event.get("asset",""),
        "stream_type": event.get("stream_type",""),
        "resolved"   : False,
    }
    db.insert_alert(alert)
    await _notify(alert)
