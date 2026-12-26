"""Automated unit & integration tests for GhostBrowser forensic engine."""

import sys
from pathlib import Path
from fastapi.testclient import TestClient

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

from app.main import app  # noqa: E402
from app.database import init_db  # noqa: E402
from app.forensic.timestamps import from_webkit_microseconds, from_prtime_microseconds  # noqa: E402
from app.forensic.privacy import redact_cookie_value, sanitize_url_for_ai  # noqa: E402
from app.config import SYNTHETIC_DIR  # noqa: E402
from scripts.generate_synthetic_evidence import generate_all_scenarios  # noqa: E402


def setup_module():
    init_db()
    generate_all_scenarios(SYNTHETIC_DIR)


def test_timestamp_conversions():
    # 2026-11-14 09:30:00 UTC in WebKit microseconds
    dt_wk, orig, fmt = from_webkit_microseconds(13439122200000000)
    assert dt_wk is not None
    assert fmt == "webkit_us"
    assert orig == "13439122200000000"

    dt_ff, _, fmt_ff = from_prtime_microseconds(1794648600000000)
    assert dt_ff is not None
    assert fmt_ff == "prtime_us"


def test_privacy_redaction():
    assert "REDACTED" in redact_cookie_value("session_id", 32)
    assert "auth/session-sensitive" in redact_cookie_value("auth_token", 16)
    cleaned = sanitize_url_for_ai("https://example.test/cb?code=secret123&page=home")
    assert "secret123" not in cleaned
    assert "page=home" in cleaned


def test_full_deleted_history_pipeline_api():
    client = TestClient(app)

    # Health check
    r = client.get("/api/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"

    # Create investigation
    inv = client.post("/api/investigations", json={
        "name": "Pytest Deleted History Case",
        "description": "Integration test using labeled synthetic Chrome artifacts.",
        "case_reference": "GB-TEST-001",
        "browser_type": "chrome",
    }).json()
    inv_id = inv["id"]

    # Load synthetic deleted-history Chrome profile & analyze
    syn = client.post(f"/api/investigations/{inv_id}/load-synthetic?scenario=deleted_history_chrome")
    assert syn.status_code == 200
    analysis = syn.json()["analysis"]
    assert analysis["artifacts"] > 10
    assert analysis["recovered"] >= 1
    assert analysis["relationships"] >= 1
    assert analysis["findings"] >= 1

    # Verify recovered records contain deleted suspicious domain
    rec = client.get(f"/api/investigations/{inv_id}/recovered-records").json()
    rec_domains = {x["domain"] for x in rec}
    assert "suspicious-site.test" in rec_domains or "malware-drop.test" in rec_domains

    # Verify cookie values are redacted
    cookies = client.get(f"/api/investigations/{inv_id}/cookies").json()
    assert len(cookies) >= 1
    for c in cookies:
        assert "REDACTED" in c["raw_metadata"]["value_preview"]

    # Verify AI assistant answers grounded in evidence
    ai = client.post(f"/api/investigations/{inv_id}/ai/query", json={"question": "What deleted records were recovered?"})
    assert ai.status_code == 200
    assert len(ai.json()["evidence_refs"]) >= 1

    # Verify reports export in JSON, CSV, and PDF
    for fmt in ("json", "csv", "pdf"):
        rep = client.post(f"/api/investigations/{inv_id}/reports", json={"format": fmt})
        assert rep.status_code == 200
        assert len(rep.content) > 100

    # Clean up test investigation
    client.delete(f"/api/investigations/{inv_id}")


def test_firefox_and_corrupted_handling():
    client = TestClient(app)
    inv = client.post("/api/investigations", json={
        "name": "Pytest Firefox Case",
        "browser_type": "firefox",
    }).json()
    inv_id = inv["id"]
    syn = client.post(f"/api/investigations/{inv_id}/load-synthetic?scenario=firefox_profile")
    assert syn.status_code == 200
    hist = client.get(f"/api/investigations/{inv_id}/history").json()
    assert any(h["domain"] == "phish-login.example" for h in hist)
    client.delete(f"/api/investigations/{inv_id}")

    inv2 = client.post("/api/investigations", json={"name": "Pytest Corrupted Case", "browser_type": "chrome"}).json()
    syn2 = client.post(f"/api/investigations/{inv2['id']}/load-synthetic?scenario=corrupted_sample")
    assert syn2.status_code == 200
    client.delete(f"/api/investigations/{inv2['id']}")
