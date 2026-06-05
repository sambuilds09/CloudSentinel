import os
import time
import uuid
from datetime import datetime

import requests
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse
from sqlalchemy.orm import Session

from database import BlockedIP, SessionLocal, get_db, init_db
from security import check_role, get_current_user

init_db()

app = FastAPI(title="CloudSentinel API Gateway", version="8.1.0")

RATE_LIMIT_CACHE = {}

FRONTEND_ORIGINS = [
    origin.strip()
    for origin in os.getenv(
        "FRONTEND_ORIGINS",
        "http://localhost:8080,http://127.0.0.1:8080",
    ).split(",")
    if origin.strip()
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=FRONTEND_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

AUTH_URL = os.getenv("AUTH_URL", "http://127.0.0.1:8002")
LOG_URL = os.getenv("LOG_URL", "http://127.0.0.1:8003")
THREAT_URL = os.getenv("THREAT_URL", "http://127.0.0.1:8004")
INCIDENT_URL = os.getenv("INCIDENT_URL", "http://127.0.0.1:8005")
ALERT_URL = os.getenv("ALERT_URL", "http://127.0.0.1:8006")
METRICS_URL = os.getenv("METRICS_URL", "http://127.0.0.1:8007")


def call_service_json(method: str, url: str, **kwargs):
    timeout = kwargs.pop("timeout", 5)
    try:
        response = requests.request(method, url, timeout=timeout, **kwargs)
    except requests.RequestException as exc:
        raise HTTPException(status_code=503, detail=f"Service unavailable: {url}") from exc

    try:
        payload = response.json()
    except ValueError:
        payload = {"detail": response.text}

    if response.status_code >= 400:
        detail = payload.get("detail", payload) if isinstance(payload, dict) else payload
        raise HTTPException(status_code=response.status_code, detail=detail)

    return payload


def fetch_dashboard_resource(name: str, url: str, fallback: dict):
    try:
        return call_service_json("GET", url, timeout=2)
    except HTTPException as exc:
        data = fallback.copy()
        data["service_error"] = {"service": name, "detail": exc.detail}
        return data


@app.middleware("http")
async def security_and_tracing_middleware(request: Request, call_next):
    ip = request.client.host
    db = SessionLocal()
    trace_id = request.headers.get("X-Trace-ID", str(uuid.uuid4()))
    request.state.trace_id = trace_id

    try:
        is_blocked = db.query(BlockedIP).filter(
            BlockedIP.ip == ip,
            BlockedIP.is_active == True,
        ).first()
        if is_blocked:
            response = HTMLResponse(content="IP blocked by CloudSentinel", status_code=403)
            response.headers["X-Trace-ID"] = trace_id
            return response

        now = time.time()
        RATE_LIMIT_CACHE[ip] = [t for t in RATE_LIMIT_CACHE.get(ip, []) if now - t < 60]
        if len(RATE_LIMIT_CACHE[ip]) >= 60:
            response = HTMLResponse(content="Rate limit exceeded", status_code=429)
            response.headers["X-Trace-ID"] = trace_id
            return response
        RATE_LIMIT_CACHE[ip].append(now)

        response = await call_next(request)
    finally:
        db.close()

    response.headers["X-Trace-ID"] = trace_id
    return response


@app.get("/")
def root():
    return {"project": "CloudSentinel", "service": "api-gateway", "status": "running"}


@app.get("/health")
def health():
    return {"service": "api-gateway", "status": "UP"}


@app.post("/auth/login")
def login(payload: dict, request: Request):
    return call_service_json(
        "POST",
        f"{AUTH_URL}/login",
        json=payload,
        headers={"X-Trace-ID": request.state.trace_id},
        timeout=5,
    )


@app.get("/dashboard")
def get_dashboard(user: dict = Depends(get_current_user), db: Session = Depends(get_db)):
    logs = fetch_dashboard_resource("log-collector", f"{LOG_URL}/logs", {"total": 0, "logs": []})
    threats = fetch_dashboard_resource("threat-detector", f"{THREAT_URL}/threats", {"total": 0, "threats": []})
    incidents = fetch_dashboard_resource("incident-service", f"{INCIDENT_URL}/incidents", {"total": 0, "incidents": []})
    alerts = fetch_dashboard_resource("alert-service", f"{ALERT_URL}/alerts", {"total": 0, "alerts": []})
    metrics = fetch_dashboard_resource("metrics-service", f"{METRICS_URL}/metrics", {"total_services": 0, "metrics": []})
    blocked = db.query(BlockedIP).all()

    return {
        "user": user,
        "summary": {
            "total_logs": logs.get("total", 0),
            "active_threats": len(threats.get("threats", [])),
            "open_incidents": len([i for i in incidents.get("incidents", []) if i["status"] == "OPEN"]),
            "alerts_generated": alerts.get("total", 0),
            "blocked_ips": len([b for b in blocked if b.is_active]),
            "security_score": max(100 - (len(threats.get("threats", [])) * 5), 0),
        },
        "logs": logs.get("logs", []),
        "threats": threats.get("threats", []),
        "incidents": incidents.get("incidents", []),
        "alerts": alerts.get("alerts", []),
        "metrics": metrics.get("metrics", []),
        "blocked_list": [
            {
                "ip": item.ip,
                "reason": item.reason,
                "risk_score": item.risk_score,
                "blocked_at": item.blocked_at,
                "is_active": item.is_active,
            }
            for item in blocked
        ],
        "service_errors": [
            item["service_error"]
            for item in [logs, threats, incidents, alerts, metrics]
            if "service_error" in item
        ],
    }


@app.post("/simulate-login-attack")
def simulate_attack(request: Request, ip: str = "192.168.1.99", user_ctx: dict = Depends(get_current_user)):
    check_role(user_ctx, ["Admin", "Security Analyst"])
    trace_id = request.state.trace_id
    for _ in range(6):
        try:
            requests.post(
                f"{AUTH_URL}/login",
                json={"username": "admin", "password": "wrong-password", "ip": ip},
                headers={"X-Trace-ID": trace_id},
                timeout=2,
            )
        except requests.RequestException as exc:
            raise HTTPException(status_code=503, detail="Auth service unavailable") from exc
    call_service_json("POST", f"{THREAT_URL}/analyze", headers={"X-Trace-ID": trace_id}, timeout=5)
    return {"message": "Brute force simulated", "attack_ip": ip, "trace_id": trace_id}


@app.post("/simulate-critical-attack")
def simulate_critical_attack(request: Request, ip: str = "1.1.1.1", user_ctx: dict = Depends(get_current_user)):
    check_role(user_ctx, ["Admin", "Security Analyst"])
    trace_id = request.state.trace_id
    for _ in range(6):
        try:
            requests.post(
                f"{AUTH_URL}/login",
                json={"username": "admin", "password": "wrong-password", "ip": ip},
                headers={"X-Trace-ID": trace_id},
                timeout=2,
            )
        except requests.RequestException as exc:
            raise HTTPException(status_code=503, detail="Auth service unavailable") from exc
    call_service_json("POST", f"{THREAT_URL}/analyze", headers={"X-Trace-ID": trace_id}, timeout=5)
    return {"message": "Critical attack simulated", "attack_ip": ip, "trace_id": trace_id}


@app.post("/simulate-admin-abuse")
def simulate_admin_abuse(request: Request, ip: str = "10.0.0.99", user_ctx: dict = Depends(get_current_user)):
    check_role(user_ctx, ["Admin", "Security Analyst"])
    trace_id = request.state.trace_id

    for _ in range(5):
        try:
            requests.post(f"{LOG_URL}/logs", json={
                "service": "api-gateway",
                "event_type": "admin_access",
                "ip": ip,
                "user": "unknown",
                "path": "/admin/config",
                "method": "GET",
                "status_code": 403,
                "message": "Unauthorized admin route access attempt",
                "trace_id": trace_id,
                "severity": "HIGH",
            }, timeout=2)
        except requests.RequestException as exc:
            raise HTTPException(status_code=503, detail="Log collector unavailable") from exc

    call_service_json("POST", f"{THREAT_URL}/analyze", headers={"X-Trace-ID": trace_id}, timeout=5)
    return {"message": "Admin abuse simulated", "attack_ip": ip, "trace_id": trace_id}


@app.post("/simulate-api-spike")
def simulate_api_spike(
    request: Request,
    ip: str = "203.0.113.45",
    count: int = 45,
    user_ctx: dict = Depends(get_current_user),
):
    check_role(user_ctx, ["Admin", "Security Analyst"])
    trace_id = request.state.trace_id
    count = max(1, min(count, 200))

    for idx in range(count):
        status_code = 429 if idx % 5 == 0 else 200
        severity = "MEDIUM" if status_code == 429 else "INFO"
        try:
            requests.post(f"{LOG_URL}/logs", json={
                "service": "api-gateway",
                "event_type": "api_spike",
                "ip": ip,
                "user": "unknown",
                "path": "/api/v1/assets",
                "method": "GET",
                "status_code": status_code,
                "message": "High-frequency API traffic simulation",
                "trace_id": trace_id,
                "severity": severity,
            }, timeout=2)
        except requests.RequestException as exc:
            raise HTTPException(status_code=503, detail="Log collector unavailable") from exc

    call_service_json("POST", f"{THREAT_URL}/analyze", headers={"X-Trace-ID": trace_id}, timeout=5)
    return {"message": "API spike simulated", "attack_ip": ip, "events": count, "trace_id": trace_id}


@app.patch("/resolve-incident/{incident_id}")
def resolve_incident(incident_id: int, observer: str = "SOC Analyst", user_ctx: dict = Depends(get_current_user)):
    check_role(user_ctx, ["Admin", "Security Analyst"])
    return call_service_json(
        "PATCH",
        f"{INCIDENT_URL}/incidents/{incident_id}/status",
        params={"status": "RESOLVED", "observer": observer},
        timeout=5,
    )


@app.delete("/clear-logs")
def clear_logs(user_ctx: dict = Depends(get_current_user)):
    check_role(user_ctx, ["Admin"])
    return call_service_json("DELETE", f"{LOG_URL}/logs", timeout=5)


@app.delete("/reset-security-data")
def reset_security_data(user_ctx: dict = Depends(get_current_user), db: Session = Depends(get_db)):
    check_role(user_ctx, ["Admin"])
    results = {
        "logs": call_service_json("DELETE", f"{LOG_URL}/logs", timeout=5),
        "threats": call_service_json("DELETE", f"{THREAT_URL}/threats", timeout=5),
        "incidents": call_service_json("DELETE", f"{INCIDENT_URL}/incidents", timeout=5),
        "alerts": call_service_json("DELETE", f"{ALERT_URL}/alerts", timeout=5),
    }
    db.query(BlockedIP).delete()
    db.commit()
    return {"message": "Security data reset", "results": results, "timestamp": datetime.utcnow()}
