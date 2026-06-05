from fastapi import FastAPI, Depends, Query
from sqlalchemy.orm import Session
from database import init_db, get_db, Log
from pydantic import BaseModel
from typing import Optional
from datetime import datetime

init_db()

app = FastAPI(title="CloudSentinel Log Collector", version="8.0.0")

@app.get("/")
def root():
    return {"service": "log-collector", "status": "healthy"}

@app.get("/health")
def health():
    return {"service": "log-collector", "status": "UP"}

class LogEvent(BaseModel):
    service: str
    event_type: str
    ip: str
    user: Optional[str] = None
    path: str
    method: str
    status_code: int
    message: str
    trace_id: Optional[str] = None
    severity: Optional[str] = "INFO"

@app.post("/logs")
def collect_log(log: LogEvent, db: Session = Depends(get_db)):
    new_log = Log(
        service=log.service, event_type=log.event_type, ip=log.ip,
        user=log.user, path=log.path, method=log.method,
        status_code=log.status_code, message=log.message,
        trace_id=log.trace_id, severity=log.severity,
        timestamp=datetime.utcnow()
    )
    db.add(new_log)
    db.commit()
    db.refresh(new_log)
    return {"message": "Log collected", "log_id": new_log.id, "trace_id": new_log.trace_id}

@app.delete("/logs")
def clear_logs(db: Session = Depends(get_db)):
    from database import Log
    db.query(Log).delete()
    db.commit()
    return {"message": "All logs cleared"}

@app.get("/logs")
def get_logs(db: Session = Depends(get_db), trace_id: Optional[str] = Query(None)):
    query = db.query(Log)
    if trace_id:
        query = query.filter(Log.trace_id == trace_id)
    logs = query.all()
    return {"total": len(logs), "logs": logs}
