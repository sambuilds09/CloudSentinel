from fastapi import FastAPI, Depends, Body, HTTPException
from sqlalchemy.orm import Session
from database import init_db, get_db, Incident, IncidentTimeline
from pydantic import BaseModel
from typing import Optional, List
from datetime import datetime

init_db()

app = FastAPI(title="CloudSentinel Incident Service", version="9.0.0")

class IncidentRequest(BaseModel):
    title: str
    service: str
    severity: str
    description: str
    source_ip: Optional[str] = None
    priority: Optional[str] = "P3"
    assigned_to: Optional[str] = "Unassigned"

class TimelineEvent(BaseModel):
    event: str
    details: str

@app.get("/")
def root():
    return {"service": "incident-service", "status": "Lifecycle Tracking Active"}

@app.get("/health")
def health():
    return {"service": "incident-service", "status": "UP"}

@app.post("/incidents")
def create_incident(data: IncidentRequest, db: Session = Depends(get_db)):
    incident_code = f"INC-{datetime.utcnow().strftime('%Y%m%d%H%M%S%f')}"
    new_incident = Incident(
        incident_code=incident_code, title=data.title,
        service=data.service, severity=data.severity,
        description=data.description, source_ip=data.source_ip,
        status="OPEN", assigned_to=data.assigned_to,
        created_at=datetime.utcnow()
    )
    db.add(new_incident)
    db.commit()
    db.refresh(new_incident)
    
    # 📝 Initial Timeline Event
    add_timeline_event(new_incident.id, "Incident Created", f"Automatic detection triggered. Initial state: {data.severity} severity.", db)
    
    return {"message": "Incident created", "incident": new_incident}

@app.post("/incidents/{incident_id}/timeline")
def post_timeline_event(incident_id: int, data: TimelineEvent, db: Session = Depends(get_db)):
    event = add_timeline_event(incident_id, data.event, data.details, db)
    return {"message": "Timeline updated", "event": event}

@app.get("/incidents/{incident_id}/timeline")
def get_timeline(incident_id: int, db: Session = Depends(get_db)):
    events = db.query(IncidentTimeline).filter(IncidentTimeline.incident_id == incident_id).order_by(IncidentTimeline.timestamp.asc()).all()
    return {"incident_id": incident_id, "timeline": events}

@app.patch("/incidents/{incident_id}/status")
def update_status(incident_id: int, status: str, observer: str = "System", db: Session = Depends(get_db)):
    incident = db.query(Incident).filter(Incident.id == incident_id).first()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    
    old_status = incident.status
    incident.status = status
    if status == "RESOLVED": incident.resolved_at = datetime.utcnow()
    
    add_timeline_event(incident_id, "Status Changed", f"Status moved from {old_status} to {status} by {observer}.", db)
    db.commit()
    return {"message": "Updated", "incident": incident}

@app.get("/incidents")
def get_incidents(db: Session = Depends(get_db)):
    return {"total": db.query(Incident).count(), "incidents": db.query(Incident).all()}

@app.delete("/incidents")
def clear_incidents(db: Session = Depends(get_db)):
    db.query(IncidentTimeline).delete()
    db.query(Incident).delete()
    db.commit()
    return {"message": "Incidents cleared"}

def add_timeline_event(incident_id: int, event: str, details: str, db: Session):
    te = IncidentTimeline(incident_id=incident_id, event=event, details=details)
    db.add(te)
    db.commit()
    db.refresh(te)
    return te
