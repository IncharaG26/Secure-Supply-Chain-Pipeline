"""
tests/test_app_and_risk.py

Lightweight tests for the Flask app routes and risk engine logic.

Note: app/requirements.txt intentionally lists vulnerable (old) versions for
supply-chain scanning. Tests run against whatever Flask is in the test env.
"""

import json, sys, os, pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from risk_engine.risk import compute_risk, decide


@pytest.fixture
def client():
    from app.app import app as flask_app
    flask_app.config["TESTING"] = True
    with flask_app.test_client() as c:
        yield c

def test_index_returns_200(client):
    resp = client.get("/")
    assert resp.status_code == 200
    assert "service" in json.loads(resp.data)

def test_health_ok(client):
    resp = client.get("/health")
    assert json.loads(resp.data)["status"] == "ok"


def _report(vulns):
    return {"dependencies": [{"fileName": f"dep-{i}", "vulnerabilities": [v]} for i, v in enumerate(vulns)]}

def test_no_vulns_safe():
    s, _ = compute_risk({"dependencies": []})
    assert s == 0 and decide(s) == ("SAFE", 0)

def test_one_high_warning():
    s, _ = compute_risk(_report([{"name": "CVE-X", "severity": "HIGH", "description": ""}]))
    assert s == 10 and decide(s) == ("WARNING", 0)

def test_two_highs_block():
    s, _ = compute_risk(_report([{"name": f"CVE-{i}", "severity": "HIGH", "description": ""} for i in range(2)]))
    assert s == 20 and decide(s) == ("BLOCK", 1)

def test_medium_boundary_safe():
    s, _ = compute_risk(_report([{"name": "CVE-M", "severity": "MEDIUM", "description": ""}]))
    assert s == 5 and decide(s) == ("SAFE", 0)   # strictly > 5 for WARNING

def test_low_weight():
    s, _ = compute_risk(_report([{"name": "CVE-L", "severity": "LOW", "description": ""}]))
    assert s == 1

def test_sample_report_blocks():
    p = os.path.join(os.path.dirname(__file__), "..", "reports", "dependency-check-report.sample.json")
    with open(p) as f:
        report = json.load(f)
    s, findings = compute_risk(report)
    assert s == 45 and len(findings) == 5
    assert decide(s) == ("BLOCK", 1)

def test_critical_equals_high():
    s, _ = compute_risk(_report([{"name": "CVE-C", "severity": "CRITICAL", "description": ""}]))
    assert s == 10

def test_unknown_severity_defaults_low():
    s, _ = compute_risk(_report([{"name": "CVE-U", "severity": "UNKNOWN", "description": ""}]))
    assert s == 1
