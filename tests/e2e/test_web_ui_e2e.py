"""Playwright Web E2E Tests against the AegisQA Sandbox FinTech Portal."""

from __future__ import annotations

import httpx
import pytest
from playwright.sync_api import Page, expect


@pytest.mark.e2e
def test_user_login_transfer_idempotency_and_access_controls(
    page: Page, live_server_url: str
) -> None:
    httpx.post(f"{live_server_url}/api/sandbox/reset", timeout=5.0)

    page.goto(live_server_url)
    expect(page.get_by_test_id("mode-badge")).to_contain_text("mode: patched")

    # 1. Login as alice
    page.get_by_test_id("login-username").fill("alice")
    page.get_by_test_id("login-password").fill("AlicePass123!")
    page.get_by_test_id("login-submit").click()

    expect(page.get_by_test_id("profile-name")).to_have_text("alice")
    expect(page.get_by_test_id("wallet-balance")).to_have_text("100,000")

    # 2. Transfer 5,000 KRW to bob with Idempotency-Key
    page.get_by_test_id("transfer-to").fill("2")
    page.get_by_test_id("transfer-amount").fill("5000")
    page.get_by_test_id("transfer-memo").fill("E2E test transfer")
    page.get_by_test_id("transfer-idempotency").fill("e2e-idem-001")
    page.get_by_test_id("transfer-submit").click()

    expect(page.get_by_test_id("transfer-status")).to_contain_text("replayed=false")
    expect(page.get_by_test_id("wallet-balance")).to_have_text("95,000")

    # 3. Replay same Idempotency-Key -> balance must remain 95,000
    page.get_by_test_id("transfer-submit").click()
    expect(page.get_by_test_id("transfer-status")).to_contain_text("replayed=true")
    expect(page.get_by_test_id("wallet-balance")).to_have_text("95,000")

    # 4. IDOR check: bob's order (#102) must be denied with 403
    page.get_by_test_id("lookup-order-id").fill("102")
    page.get_by_test_id("lookup-order-btn").click()
    expect(page.get_by_test_id("lookup-order-result")).to_contain_text("Denied 403")

    # 5. BFLA check: admin audit logs must be denied with 403
    page.get_by_test_id("admin-logs-btn").click()
    expect(page.get_by_test_id("admin-logs-result")).to_contain_text("Denied 403")

    # 6. Logout returns to login screen
    page.get_by_test_id("logout-btn").click()
    expect(page.get_by_test_id("login-submit")).to_be_visible()
