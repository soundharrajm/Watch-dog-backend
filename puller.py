"""
Cloud log puller.
Runs background tasks that periodically pull logs from each cloud provider.
Each provider's task starts/stops when credentials are saved via /config/cloud.
"""
import asyncio, json, os, logging
from datetime import datetime, timedelta

log = logging.getLogger("puller")
_tasks: dict[str, asyncio.Task] = {}
_last_pulled: dict[str, str] = {}   # provider -> last timestamp pulled

def restart_puller(provider: str, cfg: dict):
    """Called when cloud config is saved. Starts or stops the pull task."""
    if provider in _tasks and not _tasks[provider].done():
        _tasks[provider].cancel()
    if cfg.get("enabled"):
        loop = asyncio.get_event_loop()
        _tasks[provider] = loop.create_task(_pull_loop(provider, cfg))
        log.info(f"Started puller for {provider}")

def start_all_pullers():
    """Called at app startup — starts pullers for all enabled clouds."""
    from routes.config import load_config
    cfg = load_config()
    for provider, pcfg in cfg.get("clouds",{}).items():
        if pcfg.get("enabled"):
            restart_puller(provider, pcfg)

async def _pull_loop(provider: str, cfg: dict):
    interval = cfg.get("pull_interval_sec", 60)
    while True:
        try:
            await _pull(provider, cfg)
        except asyncio.CancelledError:
            break
        except Exception as e:
            log.error(f"Puller error [{provider}]: {e}")
        await asyncio.sleep(interval)

async def _pull(provider: str, cfg: dict):
    if provider == "gcp":
        await _pull_gcp(cfg)
    elif provider == "aws":
        await _pull_aws(cfg)
    elif provider == "azure":
        await _pull_azure(cfg)
    elif provider == "cdn":
        await _pull_cdn(cfg)

# ── GCP Cloud Logging ──────────────────────────────────────────────────────
async def _pull_gcp(cfg: dict):
    """
    Pull logs from GCP Cloud Logging using the service account JSON.
    Requires: google-cloud-logging package.
    """
    try:
        from google.cloud import logging as gcp_logging
        from google.oauth2 import service_account
        import json as j

        sa_json = cfg.get("service_account_json","")
        if not sa_json: return

        sa_info = j.loads(sa_json)
        creds   = service_account.Credentials.from_service_account_info(
            sa_info,
            scopes=["https://www.googleapis.com/auth/logging.read"]
        )
        client     = gcp_logging.Client(project=cfg["project_id"], credentials=creds)
        log_filter = cfg.get("log_filter", 'resource.type="http_load_balancer"')
        since      = _last_pulled.get("gcp", (datetime.utcnow()-timedelta(minutes=5)).isoformat()+"Z")

        full_filter = f'{log_filter} AND timestamp>="{since}"'
        entries = list(client.list_entries(filter_=full_filter, order_by=gcp_logging.DESCENDING, page_size=500))

        await _ingest_entries([_gcp_entry_to_dict(e) for e in entries], "gcp")
        _last_pulled["gcp"] = datetime.utcnow().isoformat()+"Z"
        log.info(f"GCP: pulled {len(entries)} entries")

    except ImportError:
        log.warning("google-cloud-logging not installed. Run: pip install google-cloud-logging")
    except Exception as e:
        log.error(f"GCP pull error: {e}")

def _gcp_entry_to_dict(entry) -> dict:
    """Convert GCP LogEntry object to plain dict."""
    d = {
        "insertId"       : entry.insert_id,
        "timestamp"      : entry.timestamp.isoformat() if entry.timestamp else "",
        "logName"        : entry.log_name,
        "severity"       : str(entry.severity),
        "resource"       : {"type": entry.resource.type, "labels": dict(entry.resource.labels)},
        "labels"         : dict(entry.labels or {}),
        "httpRequest"    : {},
        "jsonPayload"    : {},
    }
    if hasattr(entry, "http_request") and entry.http_request:
        hr = entry.http_request
        d["httpRequest"] = {
            "requestMethod" : hr.request_method,
            "requestUrl"    : hr.request_url,
            "remoteIp"      : hr.remote_ip,
            "userAgent"     : hr.user_agent,
            "status"        : hr.status,
        }
    if hasattr(entry, "payload") and isinstance(entry.payload, dict):
        d["jsonPayload"] = entry.payload
    return d

# ── AWS CloudWatch Logs ───────────────────────────────────────────────────
async def _pull_aws(cfg: dict):
    """
    Pull logs from AWS CloudWatch Logs using boto3.
    Requires: boto3 package.
    """
    try:
        import boto3
        client = boto3.client(
            "logs",
            region_name         = cfg.get("region","us-east-1"),
            aws_access_key_id   = cfg.get("access_key_id",""),
            aws_secret_access_key = cfg.get("secret_access_key",""),
        )
        log_group = cfg.get("log_group","")
        if not log_group: return

        since_ms = int((datetime.utcnow()-timedelta(minutes=5)).timestamp() * 1000)
        resp = client.filter_log_events(
            logGroupName = log_group,
            startTime    = since_ms,
            limit        = 500,
        )
        entries = []
        for e in resp.get("events",[]):
            try: entries.append({"message": e["message"], "timestamp": datetime.fromtimestamp(e["timestamp"]/1000).isoformat(), "logGroup": log_group})
            except: pass

        await _ingest_entries(entries, "aws")
        log.info(f"AWS: pulled {len(entries)} entries")

    except ImportError:
        log.warning("boto3 not installed. Run: pip install boto3")
    except Exception as e:
        log.error(f"AWS pull error: {e}")

# ── Azure Monitor Logs ────────────────────────────────────────────────────
async def _pull_azure(cfg: dict):
    """
    Pull logs from Azure Monitor Log Analytics.
    Requires: azure-monitor-query package.
    """
    try:
        from azure.monitor.query import LogsQueryClient
        from azure.identity import ClientSecretCredential

        creds  = ClientSecretCredential(
            tenant_id     = cfg.get("tenant_id",""),
            client_id     = cfg.get("client_id",""),
            client_secret = cfg.get("client_secret",""),
        )
        client = LogsQueryClient(creds)
        ws_id  = cfg.get("workspace_id","")
        if not ws_id: return

        query = "AzureDiagnostics | where TimeGenerated > ago(5m) | limit 500"
        resp  = client.query_workspace(workspace_id=ws_id, query=query, timespan=timedelta(minutes=5))
        entries = []
        if resp.tables:
            cols = [c.name for c in resp.tables[0].columns]
            for row in resp.tables[0].rows:
                entries.append(dict(zip(cols, row)))

        await _ingest_entries(entries, "azure")
        log.info(f"Azure: pulled {len(entries)} entries")

    except ImportError:
        log.warning("azure-monitor-query not installed. Run: pip install azure-monitor-query azure-identity")
    except Exception as e:
        log.error(f"Azure pull error: {e}")

# ── CDN (Cloudflare) ──────────────────────────────────────────────────────
async def _pull_cdn(cfg: dict):
    """Pull Cloudflare access logs via API."""
    try:
        import httpx
        api_key = cfg.get("api_key","")
        zone_id = cfg.get("zone_id","")
        if not api_key or not zone_id: return

        since = (datetime.utcnow()-timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
        url   = f"https://api.cloudflare.com/client/v4/zones/{zone_id}/logs/received"
        headers = {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"}
        params  = {"start": since, "count": 500, "fields": "ClientIP,ClientRequestURI,ClientRequestUserAgent,EdgeStartTimestamp"}

        async with httpx.AsyncClient() as client:
            r = await client.get(url, headers=headers, params=params, timeout=10)
            lines = r.text.strip().splitlines()
            entries = []
            for line in lines:
                try: entries.append({"clientip": **(json.loads(line))})
                except: pass

        await _ingest_entries(entries, "cdn")
        log.info(f"CDN: pulled {len(entries)} entries")

    except Exception as e:
        log.error(f"CDN pull error: {e}")

# ── Common ingest ─────────────────────────────────────────────────────────
async def _ingest_entries(entries: list, source: str):
    import db, engine, normalizer
    for entry in entries:
        ev = normalizer.normalize(entry)
        if ev:
            ev["source"] = source
            db.insert_event(ev)
            await engine.run_detection(ev)
