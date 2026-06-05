# CloudSentinel

CloudSentinel is a Kubernetes-ready security monitoring and incident response platform for microservice environments. It includes authentication, centralized log collection, threat detection, incident lifecycle tracking, alerting, metrics, and a static SOC dashboard.

## Services

- API Gateway: entry point, JWT enforcement, tracing, role checks, simulations, and dashboard aggregation.
- Auth Service: seeded demo users, JWT issuance, and login event logging.
- Log Collector: centralized security event storage.
- Threat Detector: brute-force, admin-route abuse, malicious-IP, and API spike detection.
- Incident Service: incident creation, status updates, and timeline tracking.
- Alert Service: dashboard alerts plus optional Slack or Telegram dispatch.
- Metrics Service: demo service health and performance metrics.
- Frontend: static SOC dashboard served on port 8080.

## Demo Users

| Username | Password | Role |
| --- | --- | --- |
| `admin` | `admin123` | Admin |
| `analyst` | `security123` | Security Analyst |
| `devops` | `devops123` | DevOps Engineer |
| `viewer` | `view123` | Viewer |

## Run Locally

```powershell
.\setup-all.ps1
.\start_all.ps1
```

Open the dashboard at `http://localhost:8080`.

The local launcher uses one shared SQLite database at `cloudsentinel.db`, so detections, incidents, alerts, and blocked IPs are visible across services.

## Run With Docker Compose

```powershell
docker compose up --build
```

The dashboard is available at `http://localhost:8080`, and the API Gateway docs are available at `http://localhost:8001/docs`.

## Smoke Test

With services running:

```powershell
.\.venv\Scripts\python.exe -m pytest tests
```

The integration test logs in as admin, simulates a brute-force attack, verifies threat detection, checks incident and alert creation, and confirms a viewer cannot run privileged simulations.
