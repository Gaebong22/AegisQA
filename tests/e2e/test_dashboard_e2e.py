"""Playwright Browser E2E Test for the Phase 3 AegisQA Studio Web Dashboard."""

from __future__ import annotations

import socket
import threading
import time
from typing import Generator

import httpx
import pytest
import uvicorn
from playwright.sync_api import Page, expect

from web_app.server import create_web_app


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.fixture(scope="module")
def studio_url() -> Generator[str, None, None]:
    port = _find_free_port()
    app = create_web_app()
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    url = f"http://127.0.0.1:{port}"
    deadline = time.time() + 15.0
    while time.time() < deadline:
        try:
            if httpx.get(f"{url}/api/system/status", timeout=1.0).status_code == 200:
                break
        except Exception:
            time.sleep(0.15)
    else:
        server.should_exit = True
        raise RuntimeError("Timed out waiting for AegisQA Studio server")

    yield url

    server.should_exit = True
    thread.join(timeout=5.0)


@pytest.mark.e2e
@pytest.mark.web
def test_aegisqa_studio_full_interactive_demo(page: Page, studio_url: str) -> None:
    page.goto(studio_url)
    expect(page.get_by_test_id("pill-ssrf")).to_contain_text("SSRF Guard: Active")

    # 1. Mode A: Run 1-Click Discovery & Auto-Crystallization against Vulnerable Sandbox
    page.get_by_test_id("provider-select").select_option("mock")
    page.get_by_test_id("target-preset").select_option("vulnerable")
    page.get_by_test_id("run-mode-a-btn").click()

    expect(page.get_by_test_id("kpi-confirmed")).to_have_text("8", timeout=45_000)
    expect(page.get_by_test_id("kpi-crystallized")).to_have_text("8", timeout=15_000)
    expect(page.get_by_test_id("crystallized-code")).to_contain_text("def test_crystallized_")

    # 2. Click Bidirectional Verification (Vuln caught + Patched 100% PASS)
    page.get_by_test_id("verify-bidirectional-btn").click()
    expect(page.get_by_test_id("bidirectional-result")).to_contain_text(
        "100% PASS / 0 FP", timeout=30_000
    )
    expect(page.get_by_test_id("bidirectional-result")).to_contain_text("Defects Caught")

    # 3. Mode B: Firewall & Suricata Policy QA (PASS then Regression FAIL)
    page.get_by_test_id("tab-mode-b").click()
    page.get_by_test_id("mode-b-load-clean").click()
    page.get_by_test_id("mode-b-run-btn").click()
    expect(page.get_by_test_id("mode-b-banner")).to_contain_text("MODE B QA GATE: PASS")

    page.get_by_test_id("mode-b-load-regression").click()
    page.get_by_test_id("mode-b-run-btn").click()
    expect(page.get_by_test_id("mode-b-banner")).to_contain_text("MODE B QA GATE: FAIL")
    expect(page.get_by_test_id("mb-violations")).to_contain_text("FW-002")

    # 4. Security-by-Design: SSRF Guard Live Block Test
    page.get_by_test_id("tab-security").click()
    page.get_by_test_id("ssrf-test-btn").click()
    expect(page.get_by_test_id("ssrf-result")).to_contain_text("BLOCKED BY SSRF GUARD")
