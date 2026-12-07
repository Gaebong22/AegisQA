"""Rate Limiting (OWASP API4) and Malicious Input Validation Tests."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from tests.conftest import login_headers


@pytest.mark.security
def test_login_rate_limit_enforced_after_repeated_failures(api_client: TestClient) -> None:
    """DEFECT-06 (OWASP API4:2023): Brute-force login attempts must trigger 429."""
    statuses: list[int] = []
    for _ in range(6):
        resp = api_client.post(
            "/api/auth/login",
            json={"username": "alice", "password": "WrongPassword!"},
        )
        statuses.append(resp.status_code)

    assert statuses[:5] == [401, 401, 401, 401, 401]
    assert statuses[5] == 429, f"Expected 429 rate limit on 6th attempt, got {statuses}"


@pytest.mark.security
@pytest.mark.parametrize(
    "malicious_memo",
    [
        "<script>alert(1)</script>",
        "test' UNION SELECT username, password FROM users--",
        "javascript:alert(document.cookie)",
    ],
)
def test_malicious_payloads_rejected_in_transfer_memo(
    api_client: TestClient, malicious_memo: str
) -> None:
    alice_headers = login_headers(api_client, "alice", "AlicePass123!")
    resp = api_client.post(
        "/api/transfers",
        headers={**alice_headers, "Idempotency-Key": f"tx-sec-{abs(hash(malicious_memo))}"},
        json={"to_user_id": 2, "amount": 1_000, "memo": malicious_memo},
    )
    assert resp.status_code == 400, f"Malicious memo accepted: {malicious_memo}"
