# Entry point for firewall backend
import asyncio
import json
import sqlite3
import collections
from datetime import datetime, timedelta
from fastapi import FastAPI, Request, Depends, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from sse_starlette.sse import EventSourceResponse
from apscheduler.schedulers.background import BackgroundScheduler

import firewall
from firewall import start_firewall, stop_firewall, block_ip, unblock_ip, blocked_ips
from config import LOG_DB
from database import init_db, get_blocked_ips, get_recent_attacks
from discovery import scan_network
from auth import create_access_token, verify_token, verify_token_stream

init_db()

app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

packet_queue = collections.deque(maxlen=1000)
traffic_history = collections.deque(maxlen=60)  # last 60 seconds

def sync_log_callback(data):
    if isinstance(data, dict):
        packet_queue.append(data)
        # Update traffic history (packets per second - simplistic)
        traffic_history.append({"time": datetime.now().strftime("%H:%M:%S"), "packets": len(packet_queue)})

firewall.log_callback = sync_log_callback

# Start background discovery
scheduler = BackgroundScheduler()
scheduler.add_job(scan_network, 'interval', hours=1)
scheduler.start()

class IPRequest(BaseModel):
    ip: str

class LoginRequest(BaseModel):
    username: str
    password: str

# Simple hardcoded user for demo
USERS = {"admin": "password123"}

@app.post("/api/login")
async def login(req: LoginRequest):
    if USERS.get(req.username) == req.password:
        token = create_access_token({"sub": req.username})
        return {"access_token": token, "token_type": "bearer"}
    raise HTTPException(status_code=401, detail="Invalid credentials")

@app.get("/api/status")
async def get_status(payload: dict = Depends(verify_token)):
    return {"running": firewall.sniffer is not None and firewall.sniffer.running}

@app.post("/api/start")
async def start(payload: dict = Depends(verify_token)):
    if firewall.sniffer is None or not firewall.sniffer.running:
        start_firewall()
    return {"status": "started"}

@app.post("/api/stop")
async def stop(payload: dict = Depends(verify_token)):
    stop_firewall()
    return {"status": "stopped"}

@app.post("/api/block")
async def block(req: IPRequest, payload: dict = Depends(verify_token)):
    block_ip(req.ip, "Manual block")
    return {"status": f"blocked {req.ip}"}

@app.post("/api/unblock")
async def unblock(req: IPRequest, payload: dict = Depends(verify_token)):
    unblock_ip(req.ip)
    return {"status": f"unblocked {req.ip}"}

@app.get("/api/stats")
async def get_stats(payload: dict = Depends(verify_token)):
    try:
        conn = sqlite3.connect(LOG_DB)
        cursor = conn.cursor()
        packet_count = cursor.execute("SELECT COUNT(*) FROM logs").fetchone()[0]
        conn.close()
    except Exception:
        packet_count = 0
    return {"packet_count": packet_count, "blocked_ips": get_blocked_ips()}

@app.get("/api/stream")
async def stream_packets(request: Request, payload: dict = Depends(verify_token_stream)):
    async def event_generator():
        last_seen = len(packet_queue)
        while True:
            if await request.is_disconnected():
                break
            current_len = len(packet_queue)
            if current_len > last_seen:
                new_items = list(packet_queue)[last_seen:]
                for item in new_items:
                    yield {
                        "event": "message",
                        "data": json.dumps(item)
                    }
                last_seen = current_len
            await asyncio.sleep(0.5)
    return EventSourceResponse(event_generator())

@app.get("/api/traffic-stats")
async def get_traffic_stats(payload: dict = Depends(verify_token)):
    return list(traffic_history)

@app.get("/api/attack-map")
async def attack_map(payload: dict = Depends(verify_token)):
    return get_recent_attacks(100)

@app.get("/api/graph")
async def get_graph_data(payload: dict = Depends(verify_token)):
    try:
        conn = sqlite3.connect(LOG_DB)
        cur = conn.cursor()
        cur.execute("SELECT event, COUNT(*) FROM logs GROUP BY event")
        data = cur.fetchall()
        conn.close()
        return [{"event": r[0], "count": r[1]} for r in data]
    except Exception as e:
        return {"error": str(e)}

# Optional sensor endpoint for distributed IDS
@app.post("/api/sensor-log")
async def sensor_log(data: dict):
    # No auth for simplicity; in production add a sensor key
    packet_queue.append(data)
    return {"status": "ok"}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="127.0.0.1", port=8000, reload=True)