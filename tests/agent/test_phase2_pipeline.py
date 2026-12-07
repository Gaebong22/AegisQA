"""Phase 2 End-to-End Tests: SSRF Guard, MCP Tools, Grounding, and Auto-Crystallizer."""

from __future__ import annotations

import ast
import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Generator

import httpx
import pytest
import uvicorn

from agent.invariant_compiler import _route_matches_openapi, compile_invariants
from agent.pipeline import run_phase2_pipeline
from engine.ssrf_guard import SSRFViolationError, validate_target_url
from mcp_server.aegis_mcp import mcp as aegis_mcp_server
from sandbox_target.main import create_app


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _start_sandbox_server(bug_mode: str) -> tuple[str, uvicorn.Server, threading.Thread]:
    port = _find_free_port()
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
                return url, server, thread
        except Exception:
            time.sleep(0.1)
    server.should_exit = True
    raise RuntimeError(f"Failed to start {bug_mode} sandbox server")


@pytest.fixture(scope="module")
def dual_sandbox_urls() -> Generator[tuple[str, str], None, None]:
    vuln_url, vuln_srv, vuln_th = _start_sandbox_server("vulnerable")
    patch_url, patch_srv, patch_th = _start_sandbox_server("patched")
    try:
        yield vuln_url, patch_url
    finally:
        vuln_srv.should_exit = True
        patch_srv.should_exit = True
        vuln_th.join(timeout=5.0)
        patch_th.join(timeout=5.0)


@pytest.mark.security
@pytest.mark.agent
def test_ssrf_guard_blocks_external_and_metadata_hosts() -> None:
    assert validate_target_url("http://127.0.0.1:8000/") == "http://127.0.0.1:8000"
    assert validate_target_url("http://localhost:8001") == "http://localhost:8001"

    blocked_urls = [
        "http://169.254.169.254/latest/meta-data",
        "http://metadata.google.internal/computeMetadata/v1/",
        "https://example.com/api",
        "file:///etc/passwd",
        "http://169.254.10.20:8080",
    ]
    for bad in blocked_urls:
        with pytest.raises(SSRFViolationError):
            validate_target_url(bad)


@pytest.mark.agent
def test_mcp_server_registers_security_and_qa_tools() -> None:
    assert aegis_mcp_server.name == "AegisQA-Security-Tools"
    # Verify underlying tool functions are directly importable & callable
    from mcp_server.aegis_mcp import (
        fetch_openapi_spec,
        probe_concurrent_requests,
        probe_http_endpoint,
        reset_sandbox_target,
        verify_security_policy_logs,
    )

    for fn in (
        fetch_openapi_spec,
        reset_sandbox_target,
        probe_http_endpoint,
        probe_concurrent_requests,
        verify_security_policy_logs,
    ):
        assert callable(fn)


@pytest.mark.agent
def test_openapi_grounding_guard_filters_nonexistent_routes() -> None:
    valid_routes = {"/api/wallets/{user_id}", "/api/transfers", "/api/admin/audit-logs"}
    assert _route_matches_openapi("/api/wallets/2", valid_routes) is True
    assert _route_matches_openapi("/api/transfers", valid_routes) is True
    assert _route_matches_openapi("/api/hallucinated/secret", valid_routes) is False


@pytest.mark.agent
@pytest.mark.security
def test_phase2_pipeline_discovers_crystallizes_and_runs_zero_llm_pytest(
    dual_sandbox_urls: tuple[str, str], tmp_path: Path
) -> None:
    """End-to-end proof of Dual-Brain Auto-Crystallization:
    1. Discover & 3/3 verify all seeded defects on vulnerable target.
    2. Auto-crystallize into a standalone zero-LLM pytest file.
    3. Execute the generated pytest file directly against vulnerable (MUST FAIL / catch defects)
       and against patched (MUST PASS 100% / 0 false positives).
    """
    vuln_url, patch_url = dual_sandbox_urls
    out_tests = tmp_path / "test_crystallized_regressions.py"
    out_reports = tmp_path / "reports"

    summary = run_phase2_pipeline(
        target_url=vuln_url,
        provider="mock",
        repro_runs=3,
        out_tests=out_tests,
        out_dir=out_reports,
    )

    assert summary["total_invariants"] == 8
    assert summary["confirmed_count"] == 8
    assert summary["crystallized_count"] == 8
    assert summary["overall_risk"] == "CRITICAL"
    assert out_tests.exists()
    assert (out_reports / "phase2_discovery_report.json").exists()
    assert (out_reports / "phase2_discovery_report.md").exists()

    # Verify generated Python code is syntactically valid
    ast.parse(out_tests.read_text(encoding="utf-8"))

    # Execute generated pytest suite against VULNERABLE target -> must catch regressions (exit != 0)
    env_vuln = {**os.environ, "AEGIS_TARGET_URL": vuln_url}
    res_vuln = subprocess.run(
        [sys.executable, "-m", "pytest", str(out_tests), "-v"],
        env=env_vuln,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_vuln.returncode != 0, (
        f"Auto-crystallized suite unexpectedly passed on vulnerable target!\n{res_vuln.stdout}"
    )

    # Execute the EXACT SAME generated pytest suite against PATCHED target -> must PASS 100%!
    env_patch = {**os.environ, "AEGIS_TARGET_URL": patch_url}
    res_patch = subprocess.run(
        [sys.executable, "-m", "pytest", str(out_tests), "-v"],
        env=env_patch,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_patch.returncode == 0, (
        f"Auto-crystallized suite failed on patched target (false positive)!\n"
        f"STDOUT:\n{res_patch.stdout}\nSTDERR:\n{res_patch.stderr}"
    )
    assert "8 passed" in res_patch.stdout


@pytest.mark.agent
@pytest.mark.security
def test_phase2_pipeline_reports_zero_findings_on_patched_target(
    dual_sandbox_urls: tuple[str, str], tmp_path: Path
) -> None:
    _, patch_url = dual_sandbox_urls
    summary = run_phase2_pipeline(
        target_url=patch_url,
        provider="mock",
        repro_runs=3,
        out_tests=tmp_path / "test_patched_none.py",
        out_dir=tmp_path / "reports_patched",
    )
    assert summary["total_invariants"] == 8
    assert summary["confirmed_count"] == 0
    assert summary["crystallized_count"] == 0
    assert summary["overall_risk"] == "NONE"


@pytest.mark.agent
def test_compile_invariants_mock_provider_schema() -> None:
    app = create_app(bug_mode="patched")
    plan, provider_used = compile_invariants(app.openapi(), provider="mock")
    assert provider_used == "mock:deterministic-openapi"
    assert len(plan.invariants) == 8
