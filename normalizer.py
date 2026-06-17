"""
Universal multi-cloud log normalizer.
Converts any cloud log format into a unified WatchdogEvent dict.

Supported sources:
  GCP  — httpRequest, protoPayload, jsonPayload, labels, textPayload
  AWS  — CloudWatch Logs Insights, ALB access logs, CloudTrail
  Azure— Monitor diagnostic logs, Event Hub, Activity Log
  CDN  — Akamai, Cloudflare, Fastly (structured JSON)
  Generic — any structured JSON with common field names
"""
import re, uuid
from datetime import datetime

HLS_EXTS  = [".m3u8", ".ts"]
DASH_EXTS = [".mpd", ".mp4", ".m4s"]
TOKEN_PARAMS = ["token","auth","sig","signature","drm_token",
                "playback_token","session","key","t","jwt"]

def normalize(entry: dict) -> dict | None:
    """
    Returns a unified event dict or None if entry is not stream-related.
    """
    ev = {
        "id"                 : str(uuid.uuid4())[:8],
        "timestamp"          : None,
        "source"             : "unknown",
        "log_source"         : "",
        "token"              : None,
        "ip"                 : None,
        "user_agent"         : "",
        "asset"              : "",
        "geo"                : "",
        "registered_country" : "",
        "token_expired"      : False,
        "stream_type"        : "HLS",
        "raw_log"            : entry,
    }

    # ── Timestamp ────────────────────────────────────────────────────────
    ev["timestamp"] = (
        entry.get("timestamp") or entry.get("time") or
        entry.get("receiveTimestamp") or entry.get("@timestamp") or
        entry.get("eventTime") or entry.get("TimeGenerated") or
        datetime.utcnow().isoformat()
    )

    # ── Detect source from log structure ─────────────────────────────────
    log_name = entry.get("logName","")
    if log_name or "httpRequest" in entry or "protoPayload" in entry:
        ev["source"] = "gcp"
        _parse_gcp(entry, ev)
    elif "sourceIPAddress" in entry or "userIdentity" in entry or "requestParameters" in entry:
        ev["source"] = "aws"
        _parse_aws(entry, ev)
    elif "callerIpAddress" in entry or "resourceId" in entry or "operationName" in entry:
        ev["source"] = "azure"
        _parse_azure(entry, ev)
    elif "clientip" in entry or "edgeip" in entry or "cacheStatus" in entry:
        ev["source"] = "cdn"
        _parse_cdn(entry, ev)
    else:
        ev["source"] = "generic"
        _parse_generic(entry, ev)

    # ── Fallback token from insertId / uuid ───────────────────────────────
    if not ev["token"]:
        ev["token"] = entry.get("insertId") or entry.get("requestId") or str(uuid.uuid4())[:16]

    # Skip non-stream entries that have no IP and no asset
    if not ev["ip"] and not ev["asset"]:
        return None

    ev["ip"] = ev["ip"] or "0.0.0.0"
    return ev


# ── GCP parser ────────────────────────────────────────────────────────────
def _parse_gcp(entry: dict, ev: dict):
    ev["log_source"] = entry.get("logName","").split("/logs/")[-1] if "/logs/" in entry.get("logName","") else ""

    http = entry.get("httpRequest",{}) or {}
    if http:
        ev["ip"]          = http.get("remoteIp") or http.get("serverIp","")
        ev["user_agent"]  = http.get("userAgent","")
        url               = http.get("requestUrl","")
        ev["asset"]       = _extract_asset(url)
        ev["stream_type"] = _stream_type(url)
        ev["token"]       = _extract_token_url(url) or _extract_token_header(http)

    proto = entry.get("protoPayload",{}) or {}
    if proto:
        ev["ip"]         = ev["ip"] or proto.get("ip","")
        ev["user_agent"] = ev["user_agent"] or proto.get("userAgent","")
        url = proto.get("requestUrl","") or proto.get("resourceName","")
        if url:
            ev["asset"]       = ev["asset"] or _extract_asset(url)
            ev["stream_type"] = _stream_type(url)
            ev["token"]       = ev["token"] or _extract_token_url(url)

    jp = entry.get("jsonPayload",{}) or {}
    if jp:
        ev["token"]               = ev["token"] or _first(jp, ["token","drm_token","auth_token","playback_token","session_token"])
        ev["ip"]                  = ev["ip"]    or _first(jp, ["ip","client_ip","remote_ip"]) or jp.get("x_forwarded_for","").split(",")[0].strip()
        ev["user_agent"]          = ev["user_agent"] or jp.get("user_agent","")
        ev["geo"]                 = jp.get("country","") or jp.get("geo","")
        ev["registered_country"]  = jp.get("registered_country","")
        url = _first(jp, ["url","request_url","path","asset"])
        if url:
            ev["asset"] = ev["asset"] or _extract_asset(url)

    labels = entry.get("labels",{}) or {}
    if labels:
        ev["token"]              = ev["token"] or _first(labels,["token","drm_token","session_id","playback_id"])
        ev["geo"]                = ev["geo"]   or _first(labels,["country","region"])
        ev["registered_country"] = ev["registered_country"] or labels.get("registered_country","")
        if labels.get("token_expired","").lower() in ("true","1","yes"):
            ev["token_expired"] = True


# ── AWS parser ────────────────────────────────────────────────────────────
def _parse_aws(entry: dict, ev: dict):
    ev["log_source"] = entry.get("logGroup","") or entry.get("eventSource","")
    ev["ip"]         = entry.get("sourceIPAddress","") or entry.get("clientIp","")
    ev["user_agent"] = entry.get("userAgent","")
    ev["geo"]        = entry.get("awsRegion","")  # approximation

    # ALB / CloudFront access log fields
    url = entry.get("request","") or entry.get("uri","") or entry.get("requestUri","")
    if url:
        ev["asset"]       = _extract_asset(url)
        ev["stream_type"] = _stream_type(url)
        ev["token"]       = _extract_token_url(url)

    # CloudTrail
    rp = entry.get("requestParameters",{}) or {}
    if rp:
        ev["token"] = ev["token"] or rp.get("token","") or rp.get("authToken","")


# ── Azure parser ──────────────────────────────────────────────────────────
def _parse_azure(entry: dict, ev: dict):
    ev["log_source"] = entry.get("operationName","") or entry.get("category","")
    ev["ip"]         = entry.get("callerIpAddress","") or entry.get("clientIp","")
    ev["user_agent"] = (entry.get("properties",{}) or {}).get("userAgent","")
    ev["geo"]        = (entry.get("location","") or "")[:2].upper()

    props = entry.get("properties",{}) or {}
    url   = props.get("requestUri","") or props.get("url","") or entry.get("resourceId","")
    if url:
        ev["asset"]       = _extract_asset(url)
        ev["stream_type"] = _stream_type(url)
        ev["token"]       = _extract_token_url(url)

    ev["token"] = ev["token"] or props.get("token","") or props.get("authorizationInfo","")


# ── CDN parser (Akamai, Cloudflare, Fastly) ───────────────────────────────
def _parse_cdn(entry: dict, ev: dict):
    ev["log_source"] = entry.get("service","cdn")
    ev["ip"]         = entry.get("clientip","") or entry.get("ClientIP","") or entry.get("client_ip","")
    ev["user_agent"] = entry.get("useragent","") or entry.get("UserAgent","") or entry.get("user_agent","")
    ev["geo"]        = entry.get("country","") or entry.get("CountryCode","") or entry.get("client_country","")

    url = entry.get("url","") or entry.get("URI","") or entry.get("uri","") or entry.get("requestUri","")
    if url:
        ev["asset"]       = _extract_asset(url)
        ev["stream_type"] = _stream_type(url)
        ev["token"]       = _extract_token_url(url)

    # Cloudflare specific
    ev["token"] = ev["token"] or entry.get("tokenValue","") or entry.get("cfTokenValue","")


# ── Generic parser ────────────────────────────────────────────────────────
def _parse_generic(entry: dict, ev: dict):
    ev["ip"]         = _first(entry, ["ip","client_ip","remote_ip","remoteAddr","sourceip"])
    ev["user_agent"] = _first(entry, ["user_agent","userAgent","ua","useragent"]) or ""
    ev["token"]      = _first(entry, ["token","auth","drm_token","playback_token","session"])
    ev["geo"]        = _first(entry, ["country","geo","region","location"]) or ""
    ev["registered_country"] = entry.get("registered_country","")

    url = _first(entry, ["url","uri","path","request","requestUrl","requestUri","request_url"])
    if url:
        ev["asset"]       = _extract_asset(url)
        ev["stream_type"] = _stream_type(url)
        ev["token"]       = ev["token"] or _extract_token_url(url)

    # textPayload fallback
    text = entry.get("textPayload","") or entry.get("message","") or ""
    if text and not ev["ip"]:
        m = re.search(r'\b(\d{1,3}(?:\.\d{1,3}){3})\b', text)
        if m: ev["ip"] = m.group(1)
        m = re.search(r'token[=:\s]+([A-Za-z0-9_\-\.]{16,})', text, re.IGNORECASE)
        if m: ev["token"] = ev["token"] or m.group(1)


# ── Helpers ───────────────────────────────────────────────────────────────
def _first(d: dict, keys: list) -> str:
    for k in keys:
        v = d.get(k)
        if v: return str(v)
    return ""

def _extract_asset(url: str) -> str:
    if not url: return ""
    path = url.split("?")[0]
    return path.split("/")[-1] or path

def _stream_type(url: str) -> str:
    u = url.lower()
    if any(e in u for e in HLS_EXTS):  return "HLS"
    if any(e in u for e in DASH_EXTS): return "DASH"
    return "HLS"

def _extract_token_url(url: str) -> str | None:
    for param in TOKEN_PARAMS:
        m = re.search(rf'[?&]{param}=([^&\s]+)', url, re.IGNORECASE)
        if m: return m.group(1)
    return None

def _extract_token_header(http: dict) -> str | None:
    headers = http.get("requestHeaders",{}) or {}
    if isinstance(headers, dict):
        authz = headers.get("Authorization","") or headers.get("authorization","")
        if authz.lower().startswith("bearer "):
            return authz[7:]
    return None
