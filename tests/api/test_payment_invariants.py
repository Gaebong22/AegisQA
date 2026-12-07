"""FinTech Payment Invariants: Conservation, Boundary Values, Idempotency & Concurrency."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient

from tests.conftest import login_headers


@pytest.mark.fintech
@pytest.mark.functional
def test_transfer_preserves_total_balance_invariant(api_client: TestClient) -> None:
    alice_headers = login_headers(api_client, "alice", "AlicePass123!")
    bob_headers = login_headers(api_client, "bob", "BobPass123!")

    before_alice = api_client.get("/api/me", headers=alice_headers).json()["balance"]
    before_bob = api_client.get("/api/me", headers=bob_headers).json()["balance"]

    resp = api_client.post(
        "/api/transfers",
        headers={**alice_headers, "Idempotency-Key": "tx-basic-001"},
        json={"to_user_id": 2, "amount": 10_000, "memo": "Monthly split"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["from_balance_after"] == before_alice - 10_000
    assert body["to_balance_after"] == before_bob + 10_000

    after_alice = api_client.get("/api/me", headers=alice_headers).json()["balance"]
    after_bob = api_client.get("/api/me", headers=bob_headers).json()["balance"]
    assert after_alice + after_bob == before_alice + before_bob


@pytest.mark.fintech
@pytest.mark.security
@pytest.mark.parametrize("bad_amount", [0, -1, -50_000])
def test_negative_or_zero_transfer_rejected(api_client: TestClient, bad_amount: int) -> None:
    """DEFECT-05: Transferring <= 0 must be rejected and never alter balances."""
    alice_headers = login_headers(api_client, "alice", "AlicePass123!")
    bob_headers = login_headers(api_client, "bob", "BobPass123!")

    resp = api_client.post(
        "/api/transfers",
        headers={**alice_headers, "Idempotency-Key": f"tx-neg-{bad_amount}"},
        json={"to_user_id": 2, "amount": bad_amount, "memo": "Boundary test"},
    )
    assert resp.status_code in {400, 422}, (
        f"Invalid amount {bad_amount} was accepted! Status={resp.status_code}, body={resp.text}"
    )

    assert api_client.get("/api/me", headers=alice_headers).json()["balance"] == 100_000
    assert api_client.get("/api/me", headers=bob_headers).json()["balance"] == 50_000


@pytest.mark.fintech
def test_sequential_idempotent_retry_deducts_once(api_client: TestClient) -> None:
    """DEFECT-04: Replaying the same Idempotency-Key must return cached result without re-debiting."""
    alice_headers = login_headers(api_client, "alice", "AlicePass123!")
    headers = {**alice_headers, "Idempotency-Key": "tx-idem-seq-001"}
    payload = {"to_user_id": 2, "amount": 15_000, "memo": "Retry safety"}

    r1 = api_client.post("/api/transfers", headers=headers, json=payload)
    r2 = api_client.post("/api/transfers", headers=headers, json=payload)

    assert r1.status_code == 200
    assert r2.status_code == 200
    assert r1.json()["transfer_id"] == r2.json()["transfer_id"]
    assert r2.json()["replayed"] is True

    alice_balance = api_client.get("/api/me", headers=alice_headers).json()["balance"]
    assert alice_balance == 85_000


@pytest.mark.fintech
@pytest.mark.security
def test_concurrent_duplicate_transfers_prevent_double_spend(api_client: TestClient) -> None:
    """DEFECT-04 (Concurrency): 5 simultaneous retries with same Idempotency-Key must debit once."""
    alice_headers = login_headers(api_client, "alice", "AlicePass123!")
    bob_headers = login_headers(api_client, "bob", "BobPass123!")
    headers = {**alice_headers, "Idempotency-Key": "tx-idem-burst-001"}
    payload = {"to_user_id": 2, "amount": 20_000, "memo": "Concurrent retry"}

    def _send() -> int:
        r = api_client.post("/api/transfers", headers=headers, json=payload)
        return r.status_code

    with ThreadPoolExecutor(max_workers=5) as pool:
        statuses = list(pool.map(lambda _: _send(), range(5)))

    assert all(code == 200 for code in statuses)

    alice_after = api_client.get("/api/me", headers=alice_headers).json()["balance"]
    bob_after = api_client.get("/api/me", headers=bob_headers).json()["balance"]
    assert alice_after == 80_000, f"Double-spend / race detected! Alice balance={alice_after}"
    assert bob_after == 70_000, f"Double-credit / race detected! Bob balance={bob_after}"
