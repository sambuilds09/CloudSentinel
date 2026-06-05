import os
import requests
from fastapi import FastAPI, Depends, Header, HTTPException, status
from sqlalchemy.orm import Session
from database import init_db, get_db, User
from security import get_password_hash, verify_password, create_access_token
from pydantic import BaseModel
from datetime import datetime
from typing import Optional

init_db()

app = FastAPI(title="CloudSentinel Auth Service", version="8.0.0")

LOG_COLLECTOR_URL = os.getenv("LOG_COLLECTOR_URL", "http://127.0.0.1:8003/logs")

@app.get("/")
def root():
    return {"service": "auth-service", "status": "healthy"}

@app.get("/health")
def health():
    return {"service": "auth-service", "status": "UP"}

# --- Seeding ---
def seed_users():
    db = next(get_db())
    if db.query(User).count() == 0:
        db.add_all([
            User(username="admin", password_hash=get_password_hash("admin123"), role="Admin"),
            User(username="analyst", password_hash=get_password_hash("security123"), role="Security Analyst"),
            User(username="devops", password_hash=get_password_hash("devops123"), role="DevOps Engineer"),
            User(username="viewer", password_hash=get_password_hash("view123"), role="Viewer")
        ])
        db.commit()

seed_users()

class LoginRequest(BaseModel):
    username: str
    password: str
    ip: str = "127.0.0.1"

class LoginResponse(BaseModel):
    access_token: str
    token_type: str
    username: str
    role: str

@app.post("/login", response_model=LoginResponse)
def login(data: LoginRequest, db: Session = Depends(get_db), x_trace_id: Optional[str] = Header(None)):
    user = db.query(User).filter(User.username == data.username).first()
    
    if not user or not verify_password(data.password, user.password_hash):
        log_event(data.ip, data.username, "failed_login", 401, x_trace_id)
        raise HTTPException(status_code=401, detail="Invalid credentials")

    log_event(data.ip, data.username, "login_success", 200, x_trace_id)
    access_token = create_access_token(data={"sub": user.username, "role": user.role})
    
    return {
        "access_token": access_token,
        "token_type": "bearer",
        "username": user.username,
        "role": user.role
    }

def log_event(ip: str, user: str, event_type: str, status_code: int, trace_id: str):
    log_payload = {
        "service": "auth-service",
        "event_type": event_type,
        "ip": ip,
        "user": user,
        "path": "/login",
        "method": "POST",
        "status_code": status_code,
        "message": "User login attempt",
        "trace_id": trace_id,
        "severity": "INFO" if status_code == 200 else "LOW"
    }
    try:
        requests.post(LOG_COLLECTOR_URL, json=log_payload, timeout=1)
    except:
        pass
