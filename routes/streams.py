from fastapi import APIRouter
from pydantic import BaseModel
from typing import Optional
import uuid, db, engine, normalizer
from datetime import datetime

router = APIRouter()

class StreamEvent(BaseModel):
    token             : str
    ip                : str
    user_agent        : str = ""
    asset             : str = ""
    geo               : Optional[str] = ""
    registered_country: Optional[str] = ""
    token_expired     : Optional[bool] = False
    stream_type       : Optional[str] = "HLS"

@router.post("/event")
async def ingest_event(event: StreamEvent):
    ev = event.dict()
    ev["id"]        = str(uuid.uuid4())[:8]
    ev["timestamp"] = datetime.utcnow().isoformat()
    ev["source"]    = "direct"
    db.insert_event(ev)
    await engine.run_detection(ev)
    return {"status": "ok", "id": ev["id"]}

@router.get("/")
def get_events(limit: int = 100, offset: int = 0):
    events = db.fetch_events(limit=limit, offset=offset)
    return {"total": len(events), "events": events}

@router.get("/summary")
def summary():
    return db.fetch_summary()
