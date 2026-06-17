"""
Multi-cloud log ingest route.
Accepts GCP, AWS, Azure, CDN log entries in multiple formats.
"""
from fastapi import APIRouter, UploadFile, File, HTTPException
from pydantic import BaseModel
import base64, json, uuid, db, engine, normalizer
from datetime import datetime

router = APIRouter()

class LogBatch(BaseModel):
    entries: list[dict]

class PubSubMessage(BaseModel):
    message: dict
    subscription: str | None = None

async def _process(entry: dict) -> bool:
    ev = normalizer.normalize(entry)
    if not ev:
        return False
    db.insert_event(ev)
    await engine.run_detection(ev)
    return True

@router.post("/entry")
async def ingest_single(entry: dict):
    ok = await _process(entry)
    return {"status": "ok" if ok else "skipped"}

@router.post("/batch")
async def ingest_batch(payload: LogBatch):
    ingested = skipped = 0
    for entry in payload.entries:
        if await _process(entry): ingested += 1
        else: skipped += 1
    return {"status": "ok", "ingested": ingested, "skipped": skipped}

@router.post("/upload")
async def upload_file(file: UploadFile = File(...)):
    content = await file.read()
    text    = content.decode("utf-8", errors="replace")
    entries = []

    lines = [l.strip() for l in text.splitlines() if l.strip()]
    try:
        for line in lines:
            entries.append(json.loads(line))
    except Exception:
        try:
            parsed = json.loads(text)
            entries = parsed if isinstance(parsed, list) else [parsed]
        except Exception:
            raise HTTPException(400, "Cannot parse — expected NDJSON or JSON array")

    ingested = skipped = 0
    for entry in entries:
        if await _process(entry): ingested += 1
        else: skipped += 1

    return {
        "status"  : "ok",
        "filename": file.filename,
        "total"   : len(entries),
        "ingested": ingested,
        "skipped" : skipped,
    }

@router.post("/pubsub")
async def ingest_pubsub(payload: PubSubMessage):
    try:
        data  = base64.b64decode(payload.message.get("data","")).decode("utf-8")
        entry = json.loads(data)
    except Exception as e:
        raise HTTPException(400, f"Cannot decode Pub/Sub message: {e}")
    ok = await _process(entry)
    return {"status": "ok" if ok else "skipped"}
