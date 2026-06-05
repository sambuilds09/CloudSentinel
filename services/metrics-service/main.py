from fastapi import FastAPI
from datetime import datetime
import random

app = FastAPI(title="CloudSentinel Metrics Service", version="1.0.0")

SERVICES = [
    "api-gateway",
    "auth-service",
    "log-collector",
    "threat-detector",
    "incident-service",
    "alert-service",
    "metrics-service"
]

@app.get("/")
def root():
    return {"service": "metrics-service", "message": "Metrics Service is running", "status": "healthy"}

@app.get("/health")
def health():
    return {"service": "metrics-service", "status": "UP"}

@app.get("/metrics")
def get_metrics():
    metrics = []
    for service in SERVICES:
        metrics.append({
            "service": service,
            "status": "UP",
            "cpu_usage": f"{random.randint(10, 75)}%",
            "memory_usage": f"{random.randint(20, 80)}%",
            "request_count": random.randint(100, 5000),
            "error_rate": f"{round(random.uniform(0.1, 4.5), 2)}%",
            "timestamp": datetime.utcnow().isoformat()
        })
    return {"total_services": len(metrics), "metrics": metrics}
