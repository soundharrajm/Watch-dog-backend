from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from dotenv import load_dotenv
load_dotenv()

import db, engine, ws as wsmod
from routes import streams, alerts, ingest, simulate, config as config_route

app = FastAPI(title="Watchdog — Multi-Cloud Piracy Detection", version="1.0.0")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

engine.set_broadcast(wsmod.manager.broadcast)

@app.on_event("startup")
async def startup():
    db.init_db()
    # Apply saved detection config to engine
    cfg = config_route.load_config()
    d = cfg.get("detection", {})
    engine.MAX_CONCURRENT_IPS = d.get("max_concurrent_ips", 2)
    engine.MAX_TOKENS_PER_IP  = d.get("max_tokens_per_ip", 5)
    engine.SUSPICIOUS_AGENTS  = d.get("suspicious_agents", engine.SUSPICIOUS_AGENTS)
    # Start cloud pullers for enabled providers
    import puller
    puller.start_all_pullers()

app.include_router(streams.router,      prefix="/streams",  tags=["streams"])
app.include_router(alerts.router,       prefix="/alerts",   tags=["alerts"])
app.include_router(ingest.router,       prefix="/ingest",   tags=["ingest"])
app.include_router(simulate.router,     prefix="/simulate", tags=["simulate"])
app.include_router(config_route.router, prefix="/config",   tags=["config"])

@app.get("/health")
def health():
    return {"status": "ok", "version": "1.0.0", "ws_clients": wsmod.manager.count}

@app.websocket("/ws/alerts")
async def ws_alerts(websocket: WebSocket):
    await wsmod.manager.connect(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        wsmod.manager.disconnect(websocket)
