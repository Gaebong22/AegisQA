"""Phase 3 Control Plane API & Cost Guard Tests."""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from engine.cost_guard import CostGuard, CostGuardError
from web_app.server import create_web_app


@pytest.mark.web
def test_cost_guard_enforces_daily_llm_cap_and_ip_rate_limit() -> None:
    guard = CostGuard(max_daily_llm_calls=4, max_runs_per_ip_window=2, window_seconds=60.0)

    assert guard.try_reserve_llm_calls(2) is True
    assert guard.try_reserve_llm_calls(2) is True
    assert guard.try_reserve_llm_calls(2) is False  # Exceeds cap 4

    guard.check_ip_rate_limit("127.0.0.1")
    guard.check_ip_rate_limit("127.0.0.1")
    with pytest.raises(CostGuardError):
        guard.check_ip_rate_limit("127.0.0.1")


@pytest.mark.web
def test_web_app_status_ssrf_and_mode_b_endpoints() -> None:
    app = create_web_app()
    with TestClient(app) as client:
        status_resp = client.get("/api/system/status")
        assert status_resp.status_code == 200
        status_data = status_resp.json()
        assert status_data["status"] == "ok"
        assert "vulnerable" in status_data["sandboxes"]
        assert "patched" in status_data["sandboxes"]

        # SSRF guard tester
        blocked = client.post(
            "/api/security/ssrf-test",
            json={"url": "http://169.254.169.254/latest/meta-data"},
        )
        assert blocked.status_code == 200
        assert blocked.json()["allowed"] is False

        allowed = client.post(
            "/api/security/ssrf-test",
            json={"url": "http://127.0.0.1:8000"},
        )
        assert allowed.status_code == 200
        assert allowed.json()["allowed"] is True

        # Mode B presets + clean PASS + regression FAIL
        presets = client.get("/api/mode-b/presets").json()
        clean_res = client.post("/api/runs/mode-b/verify", json=presets["clean"]).json()
        assert clean_res["gate_passed"] is True
        assert clean_res["ids_summary"]["precision"] == 1.0

        reg_res = client.post("/api/runs/mode-b/verify", json=presets["regression"]).json()
        assert reg_res["gate_passed"] is False
        assert len(reg_res["firewall_summary"]["security_violations"]) == 1


@pytest.mark.web
def test_web_app_mode_a_sse_stream_downloads_and_bidirectional_verify() -> None:
    app = create_web_app()
    with TestClient(app) as client:
        resp = client.get("/api/runs/mode-a/stream?target_preset=vulnerable&provider=mock")
        assert resp.status_code == 200
        assert "event: complete" in resp.text

        complete_payload = None
        blocks = resp.text.strip().split("\n\n")
        for block in blocks:
            if block.startswith("event: complete"):
                data_line = [ln for ln in block.splitlines() if ln.startswith("data: ")][0]
                complete_payload = json.loads(data_line[len("data: ") :])
                break

        assert complete_payload is not None
        run_id = complete_payload["run_id"]
        assert complete_payload["counts"]["confirmed"] == 8
        assert complete_payload["counts"]["crystallized_tests"] == 8

        # Downloads work
        py_dl = client.get(f"/api/runs/{run_id}/download/pytest")
        assert py_dl.status_code == 200
        assert "def test_crystallized_" in py_dl.text

        ci_dl = client.get(f"/api/runs/{run_id}/download/ci-yaml")
        assert ci_dl.status_code == 200
        assert "AegisQA Crystallized Regression Gate" in ci_dl.text

        rep_dl = client.get(f"/api/runs/{run_id}/download/report")
        assert rep_dl.status_code == 200
        assert "Discovery & Auto-Crystallization Report" in rep_dl.text

        # Live bidirectional verification
        verify = client.post(f"/api/runs/{run_id}/verify-crystallized")
        assert verify.status_code == 200
        vdata = verify.json()
        assert vdata["vulnerable_run"]["defects_caught"] is True
        assert vdata["patched_run"]["all_passed"] is True
