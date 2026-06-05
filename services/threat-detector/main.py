import os
from collections import Counter

import requests
from fastapi import Depends, FastAPI, HTTPException
from sqlalchemy.orm import Session

from database import BlockedIP, Threat, get_db, init_db

init_db()

app = FastAPI(title="CloudSentinel Threat Detector", version="5.1.0")

LOG_URL = os.getenv("LOG_URL", "http://127.0.0.1:8003/logs")
INCIDENT_URL = os.getenv("INCIDENT_URL", "http://127.0.0.1:8005/incidents")
ALERT_URL = os.getenv("ALERT_URL", "http://127.0.0.1:8006/alerts")

MALICIOUS_IPS = {"1.1.1.1", "2.2.2.2", "8.8.8.8"}


@app.get("/")
def root():
    return {"service": "threat-detector", "status": "Behavioral Analysis Active"}


@app.get("/health")
def health():
    return {"service": "threat-detector", "status": "UP"}


@app.post("/analyze")
def analyze_logs(db: Session = Depends(get_db)):
    try:
        response = requests.get(LOG_URL, timeout=5)
        response.raise_for_status()
        logs = response.json().get("logs", [])
    except requests.RequestException as exc:
        raise HTTPException(status_code=503, detail="Could not fetch logs") from exc

    ip_scores = {}
    ip_violations = {}
    api_spike_counts = Counter(
        log["ip"]
        for log in logs
        if log.get("ip") and log.get("event_type") == "api_spike"
    )

    for log in logs:
        ip = log.get("ip")
        if not ip:
            continue

        ip_scores.setdefault(ip, 0)
        ip_violations.setdefault(ip, [])

        if log.get("event_type") == "failed_login":
            ip_scores[ip] += 10
            ip_violations[ip].append("FAILED_LOGIN")
        if "/admin" in log.get("path", ""):
            ip_scores[ip] += 15
            ip_violations[ip].append("ADMIN_ACCESS")
        if log.get("status_code") in [401, 403]:
            ip_scores[ip] += 8
            ip_violations[ip].append("AUTH_FAILURE")
        if log.get("status_code") == 429:
            ip_scores[ip] += 6
            ip_violations[ip].append("RATE_LIMIT_SIGNAL")
        if ip in MALICIOUS_IPS:
            ip_scores[ip] += 50
            ip_violations[ip].append("THREAT_INTEL_MATCH")

    for ip, count in api_spike_counts.items():
        ip_scores.setdefault(ip, 0)
        ip_violations.setdefault(ip, [])
        if count >= 20:
            ip_scores[ip] += min(45 + count, 90)
            ip_violations[ip].append("API_RATE_SPIKE")

    detected = []
    for ip, score in ip_scores.items():
        if score < 30:
            continue

        risk_score = min(score, 100)
        severity = "CRITICAL" if risk_score >= 85 else ("HIGH" if risk_score >= 60 else "MEDIUM")
        threat_type = ",".join(sorted(set(ip_violations[ip])))
        threat, is_new = get_or_create_threat(db, ip, threat_type, severity, risk_score, len(ip_violations[ip]))
        detected.append(threat)

        if risk_score >= 85:
            ensure_blocked_ip(db, ip, threat.threat_type, risk_score)

        if severity in ["HIGH", "CRITICAL"] and is_new:
            create_incident(threat)

    return {"status": "Analysis Complete", "detected": len(detected)}


def get_or_create_threat(
    db: Session,
    ip: str,
    threat_type: str,
    severity: str,
    risk_score: int,
    count: int,
):
    existing = db.query(Threat).filter(
        Threat.ip == ip,
        Threat.threat_type == threat_type,
        Threat.risk_score == risk_score,
    ).first()
    if existing:
        return existing, False

    threat = Threat(
        threat_type=threat_type,
        severity=severity,
        ip=ip,
        count=count,
        risk_score=risk_score,
        message=f"Risk score {risk_score} reached for {ip}.",
    )
    db.add(threat)
    db.commit()
    db.refresh(threat)
    return threat, True


def ensure_blocked_ip(db: Session, ip: str, threat_type: str, risk_score: int):
    existing_block = db.query(BlockedIP).filter(BlockedIP.ip == ip).first()
    if existing_block:
        existing_block.is_active = True
        existing_block.reason = f"Automatic block: {threat_type}"
        existing_block.risk_score = risk_score
    else:
        db.add(BlockedIP(ip=ip, reason=f"Automatic block: {threat_type}", risk_score=risk_score))
    db.commit()


def create_incident(threat: Threat):
    try:
        inc_res = requests.post(INCIDENT_URL, json={
            "title": f"Security Alert: {threat.ip}",
            "service": "threat-detector",
            "severity": threat.severity,
            "description": threat.message,
            "source_ip": threat.ip,
        }, timeout=2)

        incident_data = inc_res.json().get("incident", {})
        incident_id = incident_data.get("id", "N/A")

        requests.post(ALERT_URL, json={
            "title": f"Detected: {threat.threat_type}",
            "message": threat.message,
            "severity": threat.severity,
            "incident_id": str(incident_id),
            "ip": threat.ip,
            "service": "threat-detector",
        }, timeout=2)
    except requests.RequestException:
        pass


@app.get("/threats")
def get_threats(db: Session = Depends(get_db)):
    threats = db.query(Threat).order_by(Threat.created_at.desc()).all()
    return {"total": len(threats), "threats": threats}


@app.delete("/threats")
def clear_threats(db: Session = Depends(get_db)):
    db.query(Threat).delete()
    db.query(BlockedIP).delete()
    db.commit()
    return {"message": "Threats and blocked IPs cleared"}
