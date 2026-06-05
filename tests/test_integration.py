import requests
import pytest


BASE_URL = "http://127.0.0.1:8001"
LOG_URL = "http://127.0.0.1:8003"
THREAT_URL = "http://127.0.0.1:8004"
INCIDENT_URL = "http://127.0.0.1:8005"
ALERT_URL = "http://127.0.0.1:8006"


@pytest.fixture(scope="module")
def admin_token():
    res = requests.post(f"{BASE_URL}/auth/login", json={"username": "admin", "password": "admin123"})
    res.raise_for_status()
    return res.json()["access_token"]


def test_full_security_workflow(admin_token):
    headers = {"Authorization": f"Bearer {admin_token}"}

    requests.delete(f"{LOG_URL}/logs")
    requests.delete(f"{THREAT_URL}/threats")
    requests.delete(f"{INCIDENT_URL}/incidents")
    requests.delete(f"{ALERT_URL}/alerts")

    attack_ip = "123.123.123.123"
    res = requests.post(f"{BASE_URL}/simulate-login-attack?ip={attack_ip}", headers=headers)
    assert res.status_code == 200

    logs_res = requests.get(f"{LOG_URL}/logs").json()
    assert logs_res["total"] >= 6

    requests.post(f"{THREAT_URL}/analyze")

    threats = requests.get(f"{THREAT_URL}/threats").json()
    found = any(t["ip"] == attack_ip for t in threats["threats"])
    assert found is True

    incidents = requests.get(f"{INCIDENT_URL}/incidents").json()
    inc_found = any(i["source_ip"] == attack_ip for i in incidents["incidents"])
    assert inc_found is True

    alerts = requests.get(f"{ALERT_URL}/alerts").json()
    assert alerts["total"] > 0


def test_unauthorized_simulation_blocked():
    res = requests.post(f"{BASE_URL}/auth/login", json={"username": "viewer", "password": "view123"})
    res.raise_for_status()
    v_token = res.json()["access_token"]

    res = requests.post(f"{BASE_URL}/simulate-login-attack", headers={"Authorization": f"Bearer {v_token}"})
    assert res.status_code == 403
