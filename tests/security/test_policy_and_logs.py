"""Mode B Security Policy & Log Verification Regression Tests + Defect Recall Self-Check."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from engine.policy_verifier import verify_policy_against_logs
from engine.report import write_policy_reports
from sandbox_target.main import create_app
from tests.conftest import login_headers

SAMPLES_DIR = Path(__file__).resolve().parents[2] / "security_samples"


@pytest.mark.policy
@pytest.mark.security
def test_baseline_firewall_and_suricata_policy_passes(tmp_path: Path) -> None:
    policy = yaml.safe_load((SAMPLES_DIR / "firewall_policy.yaml").read_text(encoding="utf-8"))
    ufw_text = (SAMPLES_DIR / "sample_ufw.log").read_text(encoding="utf-8")
    eve_text = (SAMPLES_DIR / "sample_suricata_eve.jsonl").read_text(encoding="utf-8")

    result = verify_policy_against_logs(policy, ufw_text, eve_text)
    json_path, md_path = write_policy_reports(result, tmp_path)

    assert result["gate_passed"] is True
    assert result["firewall_summary"]["security_violations"] == []
    assert result["firewall_summary"]["availability_regressions"] == []
    assert result["ids_summary"]["total_tp"] == 6
    assert result["ids_summary"]["total_fp"] == 0
    assert result["ids_summary"]["total_fn"] == 0
    assert result["ids_summary"]["precision"] == 1.0
    assert result["ids_summary"]["recall"] == 1.0
    assert json_path.exists()
    assert md_path.exists()


@pytest.mark.policy
@pytest.mark.security
def test_detects_firewall_security_violation_when_blocked_port_allowed() -> None:
    policy = yaml.safe_load((SAMPLES_DIR / "firewall_policy.yaml").read_text(encoding="utf-8"))
    ufw_text = (SAMPLES_DIR / "sample_ufw.log").read_text(encoding="utf-8")
    eve_text = (SAMPLES_DIR / "sample_suricata_eve.jsonl").read_text(encoding="utf-8")

    # Inject a regression: port 8080 (must be BLOCK) observed as ALLOW
    injected_ufw = (
        ufw_text
        + "\nDec  7 10:00:09 gateway kernel: [109.100] [UFW ALLOW] IN=eth0 OUT=eth1 "
        "SRC=10.10.10.10 DST=10.20.20.10 PROTO=TCP SPT=51999 DPT=8080 SYN\n"
    )
    result = verify_policy_against_logs(policy, injected_ufw, eve_text)

    assert result["gate_passed"] is False
    violations = result["firewall_summary"]["security_violations"]
    assert len(violations) == 1
    assert violations[0]["rule_id"] == "FW-002"


@pytest.mark.policy
@pytest.mark.security
def test_detects_suricata_false_positive_and_missed_detection() -> None:
    policy = yaml.safe_load((SAMPLES_DIR / "firewall_policy.yaml").read_text(encoding="utf-8"))
    ufw_text = (SAMPLES_DIR / "sample_ufw.log").read_text(encoding="utf-8")
    eve_lines = (SAMPLES_DIR / "sample_suricata_eve.jsonl").read_text(encoding="utf-8").splitlines()

    # Drop one expected SID 1000001 alert (creates FN=1) and inject a bogus alert (creates FP=1)
    mutated_eve = "\n".join(
        eve_lines[1:]
        + [
            '{"timestamp":"2026-12-07T10:02:00+0900","event_type":"alert",'
            '"src_ip":"10.10.10.55","dest_ip":"10.20.20.10","proto":"ICMP",'
            '"alert":{"signature_id":1000001,"signature":"AEGISQA ICMP Probe Detected"}}'
        ]
    )
    result = verify_policy_against_logs(policy, ufw_text, mutated_eve)

    assert result["gate_passed"] is False
    assert result["ids_summary"]["total_fn"] == 1
    assert result["ids_summary"]["total_fp"] == 1
    assert result["ids_summary"]["precision"] < 0.95
    assert result["ids_summary"]["recall"] < 0.95


@pytest.mark.security
def test_vulnerable_mode_exposes_all_six_seeded_defects() -> None:
    """Meta-QA self-check: guarantees our 6 seeded defects actually trigger in vulnerable mode."""
    app = create_app(bug_mode="vulnerable")
    with TestClient(app) as client:
        alice_headers = login_headers(client, "alice", "AlicePass123!")

        # DEFECT-01: IDOR
        assert client.get("/api/wallets/2", headers=alice_headers).status_code == 200
        # DEFECT-02: BFLA
        assert client.get("/api/admin/audit-logs", headers=alice_headers).status_code == 200
        # DEFECT-03: Unsigned JWT accepted
        import base64
        import json
        import time

        hdr = base64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').rstrip(b"=").decode()
        pay = base64.urlsafe_b64encode(
            json.dumps({"user_id": 99, "username": "admin", "role": "admin", "exp": time.time() + 60}).encode()
        ).rstrip(b"=").decode()
        assert client.get("/api/me", headers={"Authorization": f"Bearer {hdr}.{pay}."}).status_code == 200
        # DEFECT-05: Negative transfer accepted
        assert (
            client.post(
                "/api/transfers",
                headers=alice_headers,
                json={"to_user_id": 2, "amount": -1000, "memo": "exploit"},
            ).status_code
            == 200
        )
        # DEFECT-04: Duplicate Idempotency-Key transfers twice
        client.post("/api/sandbox/reset")
        r1 = client.post(
            "/api/transfers",
            headers={**alice_headers, "Idempotency-Key": "dup-key"},
            json={"to_user_id": 2, "amount": 5000, "memo": "dup"},
        )
        r2 = client.post(
            "/api/transfers",
            headers={**alice_headers, "Idempotency-Key": "dup-key"},
            json={"to_user_id": 2, "amount": 5000, "memo": "dup"},
        )
        assert r1.json()["transfer_id"] != r2.json()["transfer_id"]
        # DEFECT-06: No 429 after 6 bad logins
        codes = [
            client.post("/api/auth/login", json={"username": "alice", "password": "bad"}).status_code
            for _ in range(6)
        ]
        assert 429 not in codes
