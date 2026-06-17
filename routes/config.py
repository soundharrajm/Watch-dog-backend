"""
Config route — manages cloud provider credentials and backend settings.
Credentials stored in config.json (never in .env for multi-cloud flexibility).
"""
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from typing import Optional
import json, os, hashlib

router = APIRouter()
CONFIG_FILE = os.getenv("CONFIG_FILE", "config.json")
ADMIN_SECRET = os.getenv("ADMIN_SECRET", "watchdog-admin")

def _hash(s): return hashlib.sha256(s.encode()).hexdigest()

def load_config() -> dict:
    if not os.path.exists(CONFIG_FILE):
        return _default_config()
    try:
        with open(CONFIG_FILE) as f:
            return json.load(f)
    except Exception:
        return _default_config()

def save_config(cfg: dict):
    with open(CONFIG_FILE, "w") as f:
        json.dump(cfg, f, indent=2)

def _default_config() -> dict:
    return {
        "admin_secret_hash" : _hash(ADMIN_SECRET),
        "clouds": {
            "gcp"  : {"enabled": False, "project_id": "", "service_account_json": "", "log_filter": 'resource.type="http_load_balancer"', "pull_interval_sec": 60},
            "aws"  : {"enabled": False, "access_key_id": "", "secret_access_key": "", "region": "us-east-1", "log_group": "", "pull_interval_sec": 60},
            "azure": {"enabled": False, "tenant_id": "", "client_id": "", "client_secret": "", "workspace_id": "", "pull_interval_sec": 60},
            "cdn"  : {"enabled": False, "provider": "cloudflare", "api_key": "", "zone_id": "", "pull_interval_sec": 300},
        },
        "detection": {
            "max_concurrent_ips"  : 2,
            "max_tokens_per_ip"   : 5,
            "dedup_window_sec"    : 60,
            "token_spray_window"  : 30,
            "suspicious_agents"   : ["vlc","ffmpeg","curl","python","wget","aria2","mpv","streamlink","youtube-dl","yt-dlp"],
        },
        "alerts": {
            "webhook_url"  : "",
            "webhook_enabled": False,
            "email_enabled": False,
            "email_to"     : "",
        }
    }

class AuthRequest(BaseModel):
    secret: str

class CloudConfig(BaseModel):
    provider: str
    config  : dict

class DetectionConfig(BaseModel):
    max_concurrent_ips : Optional[int] = None
    max_tokens_per_ip  : Optional[int] = None
    dedup_window_sec   : Optional[int] = None
    token_spray_window : Optional[int] = None
    suspicious_agents  : Optional[list] = None

class AlertConfig(BaseModel):
    webhook_url     : Optional[str]  = None
    webhook_enabled : Optional[bool] = None
    email_enabled   : Optional[bool] = None
    email_to        : Optional[str]  = None

class ChangeSecret(BaseModel):
    current_secret: str
    new_secret    : str

def _verify(secret: str):
    cfg = load_config()
    if _hash(secret) != cfg.get("admin_secret_hash",""):
        raise HTTPException(403, "Invalid admin secret")

@router.post("/auth")
def authenticate(body: AuthRequest):
    cfg = load_config()
    if _hash(body.secret) != cfg.get("admin_secret_hash",""):
        raise HTTPException(403, "Invalid secret")
    return {"status": "ok"}

@router.get("/")
def get_config(secret: str):
    _verify(secret)
    cfg = load_config()
    # Mask secrets in response
    safe = json.loads(json.dumps(cfg))
    for cloud in safe.get("clouds",{}).values():
        for k in ["service_account_json","secret_access_key","client_secret","api_key"]:
            if cloud.get(k): cloud[k] = "••••••••"
    safe.pop("admin_secret_hash", None)
    return safe

@router.post("/cloud")
def set_cloud(body: CloudConfig, secret: str):
    _verify(secret)
    cfg = load_config()
    if body.provider not in cfg["clouds"]:
        raise HTTPException(400, f"Unknown provider: {body.provider}")
    cfg["clouds"][body.provider].update(body.config)
    save_config(cfg)
    # Notify puller to restart if needed
    from puller import restart_puller
    restart_puller(body.provider, cfg["clouds"][body.provider])
    return {"status": "saved", "provider": body.provider}

@router.post("/detection")
def set_detection(body: DetectionConfig, secret: str):
    _verify(secret)
    cfg = load_config()
    updates = {k: v for k, v in body.dict().items() if v is not None}
    cfg["detection"].update(updates)
    save_config(cfg)
    # Apply live to engine
    import engine
    d = cfg["detection"]
    engine.MAX_CONCURRENT_IPS = d.get("max_concurrent_ips", 2)
    engine.MAX_TOKENS_PER_IP  = d.get("max_tokens_per_ip", 5)
    engine.SUSPICIOUS_AGENTS  = d.get("suspicious_agents", engine.SUSPICIOUS_AGENTS)
    return {"status": "saved"}

@router.post("/alerts-config")
def set_alerts(body: AlertConfig, secret: str):
    _verify(secret)
    cfg = load_config()
    updates = {k: v for k, v in body.dict().items() if v is not None}
    cfg["alerts"].update(updates)
    save_config(cfg)
    return {"status": "saved"}

@router.post("/change-secret")
def change_secret(body: ChangeSecret):
    _verify(body.current_secret)
    cfg = load_config()
    cfg["admin_secret_hash"] = _hash(body.new_secret)
    save_config(cfg)
    return {"status": "secret updated"}

@router.get("/health-check")
def health_check(secret: str, url: str):
    _verify(secret)
    import httpx
    try:
        r = httpx.get(url + "/health", timeout=5)
        return {"ok": r.status_code == 200, "status": r.status_code}
    except Exception as e:
        return {"ok": False, "error": str(e)}
