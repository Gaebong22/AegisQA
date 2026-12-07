"""Shared pytest fixtures for API, Security, and Playwright E2E test suites."""

from __future__ import annotations

import os
import socket
import threading
import time
from typing import Generator

import httpx
import pytest
import uvicorn
from fastapi.testclient import TestClient

from sandbox_target.main import create_app


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.fixture()
def bug_mode() -> str:
    return os.getenv("AEGIS_BUG_MODE", "patched").strip().lower()


@pytest.fixture()
def api_client(bug_mode: str) -> Generator[TestClient, None, None]:
    app = create_app(bug_mode=bug_mode)
    with TestClient(app) as client:
        client.post("/api/sandbox/reset")
        yield client


def login_headers(client: TestClient, username: str, password: str) -> dict[str, str]:
    resp = client.post(
        "/api/auth/login",
        json={"username": username, "password": password},
    )
    assert resp.status_code == 200, f"Expected login 200, got {resp.status_code}: {resp.text}"
    token = resp.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture(scope="session")
def live_server_url() -> Generator[str, None, None]:
    """Spin up sandbox_target locally for Playwright E2E tests (or reuse AEGIS_TARGET_URL)."""
    external_url = os.getenv("AEGIS_TARGET_URL")
    if external_url:
        yield external_url.rstrip("/")
        return

    port = _find_free_port()
    bug_mode = os.getenv("AEGIS_BUG_MODE", "patched").strip().lower()
    app = create_app(bug_mode=bug_mode)
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(config)

    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    url = f"http://127.0.0.1:{port}"
    deadline = time.time() + 10.0
    while time.time() < deadline:
        try:
            r = httpx.get(f"{url}/health", timeout=1.0)
            if r.status_code == 200:
                break
        except Exception:
            time.sleep(0.1)
    else:
        server.should_exit = True
        raise RuntimeError("Timed out waiting for sandbox_target live server")

    yield url

    server.should_exit = True
    thread.join(timeout=5.0)
