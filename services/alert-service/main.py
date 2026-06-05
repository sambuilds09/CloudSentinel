import os
from datetime import datetime
from typing import Optional

import requests
from fastapi import Depends, FastAPI
from pydantic import BaseModel
from sqlalchemy.orm import Session

from database import Alert, get_db, init_db

init_db()

app = FastAPI(title="CloudSentinel Alert Service", version="6.1.0")

SLACK_WEBHOOK = os.getenv("SLACK_WEBHOOK_URL")
TELEGRAM_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN")
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID")
INCIDENT_URL = os.getenv("INCIDENT_URL", "http://127.0.0.1:8005")


class AlertRequest(BaseModel):
    title: str
    message: str
    severity: str
    incident_id: Optional[str] = None
    ip: Optional[str] = "N/A"
    service: Optional[str] = "Unknown"


@app.get("/")
def root():
    return {"service": "alert-service", "status": "Multi-Channel Ready"}


@app.get("/health")
def health():
    return {"service": "alert-service", "status": "UP"}


@app.post("/alerts")
def create_alert(data: AlertRequest, db: Session = Depends(get_db)):
    alert_code = f"ALT-{datetime.utcnow().strftime('%Y%m%d%H%M%S%f')}"
    full_message = (
        "CloudSentinel Security Alert\n"
        f"Threat: {data.title}\n"
        f"Severity: {data.severity}\n"
        f"IP: {data.ip}\n"
        f"Service: {data.service}\n"
        f"Incident: {data.incident_id}\n"
        f"Time: {datetime.utcnow().isoformat()}"
    )

    sent_status = "SIMULATED"
    channel = "Dashboard"

    if data.severity in ["HIGH", "CRITICAL"]:
        if SLACK_WEBHOOK:
            try:
                requests.post(SLACK_WEBHOOK, json={"text": full_message}, timeout=3)
                sent_status = "SENT"
                channel = "Slack"
            except requests.RequestException:
                sent_status = "FAILED"
        elif TELEGRAM_TOKEN and TELEGRAM_CHAT_ID:
            try:
                url = f"https://api.telegram.org/bot{TELEGRAM_TOKEN}/sendMessage"
                requests.post(url, json={"chat_id": TELEGRAM_CHAT_ID, "text": full_message}, timeout=3)
                sent_status = "SENT"
                channel = "Telegram"
            except requests.RequestException:
                sent_status = "FAILED"

    new_alert = Alert(
        alert_code=alert_code,
        title=data.title,
        message=full_message,
        severity=data.severity,
        incident_id=data.incident_id,
        sent_status=sent_status,
        channel=channel,
    )
    db.add(new_alert)
    db.commit()
    db.refresh(new_alert)

    if data.incident_id and data.incident_id != "N/A":
        try:
            requests.post(f"{INCIDENT_URL}/incidents/{data.incident_id}/timeline", json={
                "event": "Alert Generated",
                "details": f"Dispatched via {channel} with status {sent_status}.",
            }, timeout=1)
        except requests.RequestException:
            pass

    return {
        "message": f"Alert handled via {channel}",
        "status": sent_status,
        "alert_id": new_alert.alert_code,
    }


@app.get("/alerts")
def get_alerts(db: Session = Depends(get_db)):
    alerts = db.query(Alert).order_by(Alert.created_at.desc()).all()
    return {"total": len(alerts), "alerts": alerts}


@app.delete("/alerts")
def clear_alerts(db: Session = Depends(get_db)):
    db.query(Alert).delete()
    db.commit()
    return {"message": "Alerts cleared"}
