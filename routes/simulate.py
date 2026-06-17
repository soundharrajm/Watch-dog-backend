from fastapi import APIRouter
import random, uuid, db, engine, normalizer
from datetime import datetime, timedelta

router = APIRouter()

ASSETS = [
    "GoT_S08E06_1080p.m3u8","Avengers_Endgame_4K.mpd",
    "IPL_Final_2026_Live.m3u8","StrangerThings_S05E01.mpd",
    "WorldCup_Final_4K.m3u8","Gullak_S04E01_1080p.m3u8",
]
GEOS  = ["IN","US","UK","DE","SG","AE","AU","BR","PK","NG","FR","JP"]
NORMAL_UAS = [
    "Mozilla/5.0 (Windows NT 10.0) Chrome/124",
    "ExoPlayer/2.18 (Android 14)",
    "AVPlayer/5.0 (tvOS 17)",
    "Shaka-Player/4.3",
]
PIRATE_UAS = [
    "VLC/3.0.18 (Windows)","ffmpeg/6.1",
    "python-requests/2.31","curl/8.2.1",
    "mpv/0.36","streamlink/6.0",
]

def rip():   return f"{random.randint(1,254)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}"
def rtok():  return uuid.uuid4().hex[:32]
def ts(s=0): return (datetime.utcnow()-timedelta(seconds=s)).isoformat()+"Z"

def _gcp(ip, ua, url, token, geo, reg, expired=False):
    return {
        "insertId"  : uuid.uuid4().hex[:16],
        "timestamp" : ts(random.randint(0,60)),
        "logName"   : "projects/ott-platform-prod/logs/requests",
        "resource"  : {"type":"http_load_balancer","labels":{"project_id":"ott-platform-prod"}},
        "httpRequest": {"requestMethod":"GET","requestUrl":url,"remoteIp":ip,"userAgent":ua,"status":200},
        "labels"    : {
            "drm_token"          : token,
            "registered_country" : reg,
            "country"            : geo,
            "token_expired"      : str(expired).lower(),
        },
    }

async def _run(entry):
    ev = normalizer.normalize(entry)
    if ev:
        db.insert_event(ev)
        await engine.run_detection(ev)

@router.post("/normal")
async def sim_normal(count: int = 5):
    for _ in range(count):
        token=rtok(); geo=random.choice(GEOS); asset=random.choice(ASSETS)
        url=f"https://cdn.ott-platform.com/streams/{asset}?token={token}"
        await _run(_gcp(rip(), random.choice(NORMAL_UAS), url, token, geo, geo))
    return {"simulated": count, "type": "normal"}

@router.post("/concurrent")
async def sim_concurrent(count: int = 4):
    token=rtok(); asset=random.choice(ASSETS)
    url=f"https://cdn.ott-platform.com/streams/{asset}?token={token}"
    for _ in range(count):
        geo=random.choice(GEOS)
        await _run(_gcp(rip(), random.choice(NORMAL_UAS+PIRATE_UAS), url, token, geo, "IN"))
    return {"simulated": count, "type": "concurrent_ip"}

@router.post("/suspicious_agent")
async def sim_suspicious(count: int = 3):
    for _ in range(count):
        token=rtok(); geo=random.choice(GEOS); asset=random.choice(ASSETS)
        url=f"https://cdn.ott-platform.com/streams/{asset}?token={token}"
        await _run(_gcp(rip(), random.choice(PIRATE_UAS), url, token, geo, geo))
    return {"simulated": count, "type": "suspicious_agent"}

@router.post("/geo_mismatch")
async def sim_geo(count: int = 2):
    for _ in range(count):
        token=rtok(); reg=random.choice(GEOS)
        geo=random.choice([g for g in GEOS if g!=reg])
        asset=random.choice(ASSETS)
        url=f"https://cdn.ott-platform.com/streams/{asset}?token={token}"
        await _run(_gcp(rip(), random.choice(NORMAL_UAS), url, token, geo, reg))
    return {"simulated": count, "type": "geo_mismatch"}

@router.post("/expired_token")
async def sim_expired(count: int = 2):
    for _ in range(count):
        token=rtok(); geo=random.choice(GEOS); asset=random.choice(ASSETS)
        url=f"https://cdn.ott-platform.com/streams/{asset}?token={token}"
        ev=normalizer.normalize(_gcp(rip(), random.choice(PIRATE_UAS), url, token, geo, geo, expired=True))
        if ev:
            ev["token_expired"]=True
            db.insert_event(ev)
            await engine.run_detection(ev)
    return {"simulated": count, "type": "expired_token"}

@router.post("/token_spray")
async def sim_spray():
    ip=rip(); asset=random.choice(ASSETS)
    for _ in range(8):
        token=rtok(); geo=random.choice(GEOS)
        url=f"https://cdn.ott-platform.com/streams/{asset}?token={token}"
        await _run(_gcp(ip, random.choice(NORMAL_UAS), url, token, geo, geo))
    return {"simulated": 8, "type": "token_spray"}

@router.post("/all")
async def sim_all():
    await sim_normal(8)
    await sim_concurrent(4)
    await sim_suspicious(3)
    await sim_geo(2)
    await sim_expired(2)
    await sim_spray()
    return {"status": "all scenarios simulated"}

@router.delete("/reset")
def reset():
    db.reset_all()
    return {"status": "reset"}
