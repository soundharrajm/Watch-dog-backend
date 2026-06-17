from fastapi import APIRouter
from typing import Optional
import db

router = APIRouter()

@router.get("/")
def get_alerts(severity: Optional[str] = None, resolved: Optional[bool] = None, limit: int = 200):
    alerts = db.fetch_alerts(severity=severity, resolved=resolved, limit=limit)
    return {"total": len(alerts), "alerts": alerts}

@router.post("/{alert_id}/resolve")
def resolve_alert(alert_id: str):
    ok = db.resolve_alert(alert_id)
    return {"status": "resolved" if ok else "not_found"}

@router.delete("/clear")
def clear_alerts():
    db.clear_alerts()
    return {"status": "cleared"}
