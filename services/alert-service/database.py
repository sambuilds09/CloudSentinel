import os
from sqlalchemy import Column, Integer, String, Float, DateTime, Boolean, Text, create_engine
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker
from datetime import datetime

# Database Connection URL
# Format: postgresql://user:password@host:port/dbname
DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./cloudsentinel.db")

# Use 'check_same_thread' only for SQLite
if DATABASE_URL.startswith("sqlite"):
    engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})
else:
    engine = create_engine(DATABASE_URL)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

# --- Models ---

class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, index=True)
    password_hash = Column(String)
    role = Column(String, default="Viewer")
    created_at = Column(DateTime, default=datetime.utcnow)

class Log(Base):
    __tablename__ = "logs"
    id = Column(Integer, primary_key=True, index=True)
    service = Column(String)
    event_type = Column(String)
    ip = Column(String)
    user = Column(String, nullable=True)
    path = Column(String)
    method = Column(String)
    status_code = Column(Integer)
    message = Column(Text)
    trace_id = Column(String, nullable=True)
    severity = Column(String, default="INFO")
    timestamp = Column(DateTime, default=datetime.utcnow)

class Threat(Base):
    __tablename__ = "threats"
    id = Column(Integer, primary_key=True, index=True)
    threat_type = Column(String)
    severity = Column(String)
    ip = Column(String)
    user = Column(String, nullable=True)
    count = Column(Integer)
    risk_score = Column(Integer)
    message = Column(Text)
    created_at = Column(DateTime, default=datetime.utcnow)

class Incident(Base):
    __tablename__ = "incidents"
    id = Column(Integer, primary_key=True, index=True)
    incident_code = Column(String, unique=True)
    title = Column(String)
    service = Column(String)
    severity = Column(String)
    description = Column(Text)
    source_ip = Column(String, nullable=True)
    status = Column(String, default="OPEN")
    assigned_to = Column(String, default="Unassigned")
    created_at = Column(DateTime, default=datetime.utcnow)
    resolved_at = Column(DateTime, nullable=True)

class Alert(Base):
    __tablename__ = "alerts"
    id = Column(Integer, primary_key=True, index=True)
    alert_code = Column(String, unique=True)
    title = Column(String)
    message = Column(Text)
    severity = Column(String)
    incident_id = Column(String, nullable=True)
    sent_status = Column(String, default="PENDING")
    channel = Column(String, default="Simulation")
    created_at = Column(DateTime, default=datetime.utcnow)

class BlockedIP(Base):
    __tablename__ = "blocked_ips"
    id = Column(Integer, primary_key=True, index=True)
    ip = Column(String, unique=True)
    reason = Column(String)
    risk_score = Column(Integer)
    blocked_at = Column(DateTime, default=datetime.utcnow)
    is_active = Column(Boolean, default=True)

class IncidentTimeline(Base):
    __tablename__ = "incident_timeline"
    id = Column(Integer, primary_key=True, index=True)
    incident_id = Column(Integer)
    event = Column(String)
    details = Column(Text)
    timestamp = Column(DateTime, default=datetime.utcnow)

class AuditEvent(Base):
    __tablename__ = "audit_events"
    id = Column(Integer, primary_key=True, index=True)
    action = Column(String)
    actor = Column(String)
    description = Column(Text)
    timestamp = Column(DateTime, default=datetime.utcnow)

# Create tables
def init_db():
    Base.metadata.create_all(bind=engine)

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
