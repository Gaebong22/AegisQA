"""API Authentication, JWT Integrity, IDOR (API1), and BFLA (API5) Tests."""

from __future__ import annotations

import base64
import json
import time

import pytest
from fastapi.testclient import TestClient

from tests.conftest import login_headers


def _b64url(obj: dict) -> str:
    raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


@pytest.mark.functional
def test_valid_login_and_own_resources(api_client: TestClient) -> None:
    headers = login_headers(api_client, "alice", "AlicePass123!")

    me = api_client.get("/api/me", headers=headers)
    assert me.status_code == 200
    assert me.json()["username"] == "alice"
    assert me.json()["balance"] == 100_000

    wallet = api_client.get("/api/wallets/1", headers=headers)
    assert wallet.status_code == 200
    assert wallet.json()["user_id"] == 1

    order = api_client.get("/api/orders/101", headers=headers)
    assert order.status_code == 200
    assert order.json()["order_id"] == 101


@pytest.mark.functional
def test_admin_can_read_audit_logs(api_client: TestClient) -> None:
    admin_headers = login_headers(api_client, "admin", "AdminPass123!")
    resp = api_client.get("/api/admin/audit-logs", headers=admin_headers)
    assert resp.status_code == 200
    assert len(resp.json()) >= 2


@pytest.mark.security
def test_idor_blocked_for_other_users_wallet_and_order(api_client: TestClient) -> None:
    """DEFECT-01 (OWASP API1:2023): Alice must never read Bob's wallet or order."""
    alice_headers = login_headers(api_client, "alice", "AlicePass123!")

    bob_wallet = api_client.get("/api/wallets/2", headers=alice_headers)
    assert bob_wallet.status_code == 403, f"IDOR detected on wallet! Response: {bob_wallet.text}"

    bob_order = api_client.get("/api/orders/102", headers=alice_headers)
    assert bob_order.status_code == 403, f"IDOR detected on order! Response: {bob_order.text}"


@pytest.mark.security
def test_bfla_blocked_for_regular_user_on_admin_endpoint(api_client: TestClient) -> None:
    """DEFECT-02 (OWASP API5:2023): Regular user must never access admin audit logs."""
    alice_headers = login_headers(api_client, "alice", "AlicePass123!")
    resp = api_client.get("/api/admin/audit-logs", headers=alice_headers)
    assert resp.status_code == 403, f"BFLA detected! Regular user read admin logs: {resp.text}"


@pytest.mark.security
def test_jwt_alg_none_and_tampered_signature_rejected(api_client: TestClient) -> None:
    """DEFECT-03 (OWASP API2:2023): Forged alg:none and tampered HS256 tokens must return 401."""
    now = int(time.time())
    forged_payload = {
        "sub": "99",
        "user_id": 99,
        "username": "admin",
        "role": "admin",
        "iat": now,
        "exp": now + 3600,
    }

    alg_none_token = f"{_b64url({'alg': 'none', 'typ': 'JWT'})}.{_b64url(forged_payload)}."
    resp_none = api_client.get(
        "/api/admin/audit-logs",
        headers={"Authorization": f"Bearer {alg_none_token}"},
    )
    assert resp_none.status_code == 401, f"JWT alg:none accepted! Response: {resp_none.text}"

    tampered_hs256 = (
        f"{_b64url({'alg': 'HS256', 'typ': 'JWT'})}."
        f"{_b64url(forged_payload)}.invalid-signature-bytes"
    )
    resp_tampered = api_client.get(
        "/api/me",
        headers={"Authorization": f"Bearer {tampered_hs256}"},
    )
    assert resp_tampered.status_code == 401, (
        f"Tampered HS256 JWT accepted! Response: {resp_tampered.text}"
    )
