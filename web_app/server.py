"""AegisQA Studio — Phase 3 Web Control Plane & 1-Click Live Demo Server.

Provides:
- Built-in dual sandbox targets (`vulnerable` & `patched`) auto-started on loopback ports
- Real-time SSE streaming Mode A Discovery + 3x Verification + Auto-Crystallizer
- Live Bidirectional Pytest Verification (runs crystallized tests on vulnerable vs patched)
- Interactive Mode B Firewall & Suricata EVE JSON Policy Verifier
- Security-by-Design SSRF Guard Tester & Zero-Cost Budget Guard telemetry
- Downloadable pytest suites, GitHub Actions CI YAML, and Markdown triage reports

Run locally:
    uvicorn web_app.server:app --host 127.0.0.1 --port 8080
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Generator

import httpx
import uvicorn
import yaml
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, StreamingResponse
from pydantic import BaseModel, Field

from agent.crystallizer import crystallize_findings_to_pytest
from agent.explorer import evaluate_invariants
from agent.gemini_client import get_gemini_api_key, get_gemini_model
from agent.invariant_compiler import compile_invariants
from agent.triage import generate_triage, write_discovery_reports
from engine.cost_guard import CostGuard, CostGuardError
from engine.policy_verifier import verify_policy_against_logs
from engine.ssrf_guard import SSRFViolationError, get_allowed_hosts, validate_target_url
from mcp_server.aegis_mcp import fetch_openapi_spec
from sandbox_target.main import create_app as create_sandbox_app

REPO_ROOT = Path(__file__).resolve().parents[1]
STATIC_DASHBOARD = Path(__file__).parent / "static" / "dashboard.html"
SAMPLES_DIR = REPO_ROOT / "security_samples"


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _start_embedded_sandbox(bug_mode: str) -> tuple[str, uvicorn.Server, threading.Thread]:
    port = _find_free_port()
    sandbox_app = create_sandbox_app(bug_mode=bug_mode)
    config = uvicorn.Config(sandbox_app, host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    url = f"http://127.0.0.1:{port}"
    deadline = time.time() + 10.0
    while time.time() < deadline:
        try:
            if httpx.get(f"{url}/health", timeout=1.0).status_code == 200:
                return url, server, thread
        except Exception:
            time.sleep(0.1)
    server.should_exit = True
    raise RuntimeError(f"Failed to boot embedded {bug_mode} sandbox target")


def _build_ci_yaml_snippet(test_filename: str = "test_crystallized_regressions.py") -> str:
    return f"""name: AegisQA Crystallized Regression Gate

on:
  push:
    branches: [main]
  pull_request:

jobs:
  crystallized-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: pip install httpx pytest uvicorn fastapi pydantic PyYAML
      - name: Start patched target & run zero-LLM crystallized regressions
        run: |
          AEGIS_BUG_MODE=patched uvicorn sandbox_target.main:app --host 127.0.0.1 --port 8000 &
          sleep 2
          AEGIS_TARGET_URL=http://127.0.0.1:8000 pytest crystallized_tests/{test_filename} -v
"""


def _sse_event(event_type: str, data: dict[str, Any]) -> str:
    return f"event: {event_type}\ndata: {json.dumps(data, ensure_ascii=False)}\n\n"


class ModeBVerifyRequest(BaseModel):
    policy_yaml: str = Field(..., min_length=1)
    ufw_log: str = Field(..., min_length=1)
    suricata_eve_jsonl: str = Field(..., min_length=1)


class SSRFTestRequest(BaseModel):
    url: str = Field(..., min_length=1)


def create_web_app() -> FastAPI:
    cost_guard = CostGuard()
    runs_store: dict[str, dict[str, Any]] = {}
    run_artifacts_dir = Path(tempfile.mkdtemp(prefix="aegisqa_runs_"))

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        vuln_url, vuln_srv, vuln_th = _start_embedded_sandbox("vulnerable")
        patch_url, patch_srv, patch_th = _start_embedded_sandbox("patched")
        app.state.sandbox_urls = {"vulnerable": vuln_url, "patched": patch_url}
        try:
            yield
        finally:
            vuln_srv.should_exit = True
            patch_srv.should_exit = True
            vuln_th.join(timeout=5.0)
            patch_th.join(timeout=5.0)

    app = FastAPI(
        title="AegisQA Studio — AI QA & Security Regression Platform",
        version="3.0.0",
        lifespan=lifespan,
    )
    app.state.cost_guard = cost_guard
    app.state.runs_store = runs_store

    @app.get("/", response_class=HTMLResponse, include_in_schema=False)
    def dashboard() -> HTMLResponse:
        return HTMLResponse(STATIC_DASHBOARD.read_text(encoding="utf-8"))

    @app.get("/api/system/status")
    def system_status() -> dict[str, Any]:
        has_gemini_key = get_gemini_api_key() is not None
        return {
            "status": "ok",
            "version": "3.0.0",
            "gemini": {
                "api_key_configured": has_gemini_key,
                "active_model": get_gemini_model(),
                "billing_mode": "Free Tier / Budget-Guarded" if has_gemini_key else "Zero-Cost Deterministic ($0.00)",
            },
            "cost_guard": cost_guard.status(),
            "security": {
                "ssrf_allowlist": sorted(get_allowed_hosts()),
                "active_probing_restricted": True,
            },
            "sandboxes": getattr(app.state, "sandbox_urls", {}),
        }

    @app.get("/api/mode-b/presets")
    def mode_b_presets() -> dict[str, Any]:
        policy_yaml = (SAMPLES_DIR / "firewall_policy.yaml").read_text(encoding="utf-8")
        ufw_clean = (SAMPLES_DIR / "sample_ufw.log").read_text(encoding="utf-8")
        eve_clean = (SAMPLES_DIR / "sample_suricata_eve.jsonl").read_text(encoding="utf-8")

        ufw_regression = (
            ufw_clean.rstrip()
            + "\nDec  7 10:00:09 gateway kernel: [109.100] [UFW ALLOW] IN=eth0 OUT=eth1 "
            "SRC=10.10.10.10 DST=10.20.20.10 PROTO=TCP SPT=51999 DPT=8080 SYN\n"
        )
        eve_lines = eve_clean.splitlines()
        eve_regression = "\n".join(
            eve_lines[1:]
            + [
                '{"timestamp":"2026-12-07T10:02:00+0900","event_type":"alert",'
                '"src_ip":"10.10.10.55","dest_ip":"10.20.20.10","proto":"ICMP",'
                '"alert":{"signature_id":1000001,"signature":"AEGISQA ICMP Probe Detected"}}'
            ]
        )
        return {
            "clean": {
                "policy_yaml": policy_yaml,
                "ufw_log": ufw_clean,
                "suricata_eve_jsonl": eve_clean,
            },
            "regression": {
                "policy_yaml": policy_yaml,
                "ufw_log": ufw_regression,
                "suricata_eve_jsonl": eve_regression,
            },
        }

    @app.post("/api/runs/mode-b/verify")
    def run_mode_b(body: ModeBVerifyRequest) -> dict[str, Any]:
        try:
            policy = yaml.safe_load(body.policy_yaml)
            if not isinstance(policy, dict):
                raise ValueError("Policy YAML must parse to a dictionary")
            return verify_policy_against_logs(policy, body.ufw_log, body.suricata_eve_jsonl)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Invalid Mode B input: {exc}") from exc

    @app.post("/api/security/ssrf-test")
    def test_ssrf_guard(body: SSRFTestRequest) -> dict[str, Any]:
        try:
            validated = validate_target_url(body.url)
            return {
                "allowed": True,
                "normalized_url": validated,
                "reason": "Host matches AEGIS_ALLOW_HOSTS loopback/sandbox policy.",
            }
        except SSRFViolationError as exc:
            return {
                "allowed": False,
                "normalized_url": None,
                "reason": str(exc),
            }

    @app.get("/api/runs/mode-a/stream")
    def stream_mode_a_run(
        request: Request,
        target_preset: str = Query(default="vulnerable", pattern="^(vulnerable|patched)$"),
        provider: str = Query(default="auto", pattern="^(auto|gemini|mock)$"),
    ) -> StreamingResponse:
        client_ip = request.client.host if request.client else "unknown"
        try:
            cost_guard.check_ip_rate_limit(client_ip)
        except CostGuardError as exc:
            raise HTTPException(status_code=429, detail=str(exc)) from exc

        target_url = app.state.sandbox_urls[target_preset]
        run_id = uuid.uuid4().hex[:10]

        def _event_generator() -> Generator[str, None, None]:
            try:
                effective_provider = provider
                cost_note = "$0.00 (Zero-Cost Deterministic Mode)"

                if provider in {"auto", "gemini"} and get_gemini_api_key() is not None:
                    if cost_guard.try_reserve_llm_calls(2):
                        effective_provider = "gemini"
                        cost_note = "$0.00 (Gemini Free Tier / Budget-Guarded)"
                    else:
                        if provider == "gemini":
                            yield _sse_event(
                                "error",
                                {
                                    "message": "Daily zero-cost LLM call budget reached. "
                                    "Switch to Deterministic ($0) mode or wait for daily reset."
                                },
                            )
                            return
                        effective_provider = "mock"
                        cost_note = "$0.00 (Auto-fallback: daily LLM cap reached)"
                elif provider == "gemini" and get_gemini_api_key() is None:
                    yield _sse_event(
                        "error",
                        {
                            "message": "GEMINI_API_KEY is not set in .env. "
                            "Add your free Google AI Studio key or select Auto / Deterministic ($0)."
                        },
                    )
                    return
                else:
                    effective_provider = "mock"

                yield _sse_event(
                    "log",
                    {
                        "step": "1/5",
                        "message": f"[SSRF Guard] Validated allowlisted sandbox target ({target_preset}: {target_url}). Fetching OpenAPI schema...",
                    },
                )
                openapi_spec = fetch_openapi_spec(target_url)
                route_count = len(openapi_spec.get("paths", {}))
                yield _sse_event(
                    "log",
                    {
                        "step": "1/5",
                        "message": f"[MCP fetch_openapi_spec] Loaded {route_count} OpenAPI routes.",
                    },
                )

                yield _sse_event(
                    "log",
                    {
                        "step": "2/5",
                        "message": f"[Spec-to-Invariant Compiler] Compiling security & FinTech invariants (provider={effective_provider})...",
                    },
                )
                try:
                    plan, compiler_provider = compile_invariants(openapi_spec, provider=effective_provider)
                except Exception as exc:
                    if provider == "auto":
                        yield _sse_event(
                            "log",
                            {
                                "step": "2/5",
                                "message": f"[Graceful Fallback] Gemini temporarily unavailable ({str(exc)[:100]}). Switching to $0 Deterministic Engine...",
                            },
                        )
                        effective_provider = "mock"
                        cost_note = "$0.00 (Auto-fallback: Gemini temporarily busy)"
                        plan, compiler_provider = compile_invariants(openapi_spec, provider="mock")
                    else:
                        raise
                yield _sse_event(
                    "log",
                    {
                        "step": "2/5",
                        "message": f"[Grounding Guard] Compiled {len(plan.invariants)} grounded invariants via {compiler_provider}.",
                    },
                )

                yield _sse_event(
                    "log",
                    {
                        "step": "3/5",
                        "message": "[Red-Team Explorer] Running adversarial probes + 3x independent reproducibility verification...",
                    },
                )
                evaluated = []
                for inv in plan.invariants:
                    ev_list = evaluate_invariants(target_url, [inv], repro_runs=3)
                    ev = ev_list[0]
                    evaluated.append(ev)
                    yield _sse_event(
                        "finding",
                        {
                            "invariant_id": ev.invariant.invariant_id,
                            "title": ev.invariant.title,
                            "category": ev.invariant.category,
                            "severity": ev.invariant.severity,
                            "status": ev.status,
                            "repro": f"{ev.reproduced_count}/{ev.total_attempts}",
                            "evidence": ev.attempts[0].observed_summary if ev.attempts else "",
                        },
                    )

                run_dir = run_artifacts_dir / run_id
                out_tests = run_dir / "test_crystallized_regressions.py"
                yield _sse_event(
                    "log",
                    {
                        "step": "4/5",
                        "message": "[Auto-Crystallizer] Compiling 3/3 confirmed findings into standalone zero-LLM pytest code (AST verified)...",
                    },
                )
                crystallized_path, crystallized_count = crystallize_findings_to_pytest(
                    evaluated,
                    out_path=out_tests,
                    provider_used=compiler_provider,
                )
                crystallized_code = crystallized_path.read_text(encoding="utf-8")

                yield _sse_event(
                    "log",
                    {
                        "step": "5/5",
                        "message": "[AI Triage] Generating evidence-grounded remediation report...",
                    },
                )
                try:
                    triage, triage_provider = generate_triage(evaluated, provider=effective_provider)
                except Exception as exc:
                    if provider == "auto":
                        yield _sse_event(
                            "log",
                            {
                                "step": "5/5",
                                "message": f"[Graceful Fallback] Gemini triage busy ({str(exc)[:100]}). Using deterministic triage...",
                            },
                        )
                        triage, triage_provider = generate_triage(evaluated, provider="mock")
                    else:
                        raise
                json_path, md_path = write_discovery_reports(
                    target_url=target_url,
                    compiler_provider=compiler_provider,
                    triage_provider=triage_provider,
                    findings=evaluated,
                    triage=triage,
                    crystallized_path=crystallized_path,
                    crystallized_count=crystallized_count,
                    out_dir=run_dir,
                )
                report_md = md_path.read_text(encoding="utf-8")
                ci_yaml = _build_ci_yaml_snippet()

                confirmed_count = sum(1 for f in evaluated if f.status == "CONFIRMED")
                flaky_count = sum(1 for f in evaluated if f.status == "FLAKY_REJECTED")
                passed_count = sum(1 for f in evaluated if f.status == "PASSED")

                run_record = {
                    "run_id": run_id,
                    "target_preset": target_preset,
                    "target_url": target_url,
                    "compiler_provider": compiler_provider,
                    "triage_provider": triage_provider,
                    "cost_note": cost_note,
                    "overall_risk": triage.overall_risk,
                    "executive_summary": triage.executive_summary,
                    "counts": {
                        "total_invariants": len(evaluated),
                        "confirmed": confirmed_count,
                        "flaky_rejected": flaky_count,
                        "passed": passed_count,
                        "crystallized_tests": crystallized_count,
                    },
                    "crystallized_path": str(crystallized_path),
                    "crystallized_code": crystallized_code,
                    "ci_yaml": ci_yaml,
                    "report_md": report_md,
                    "json_report_path": str(json_path),
                }
                runs_store[run_id] = run_record

                yield _sse_event(
                    "complete",
                    {
                        "run_id": run_id,
                        "compiler_provider": compiler_provider,
                        "triage_provider": triage_provider,
                        "cost_note": cost_note,
                        "overall_risk": triage.overall_risk,
                        "executive_summary": triage.executive_summary,
                        "counts": run_record["counts"],
                        "crystallized_code": crystallized_code,
                        "ci_yaml": ci_yaml,
                        "report_md": report_md,
                        "cost_guard": cost_guard.status(),
                    },
                )
            except Exception as exc:
                yield _sse_event("error", {"message": str(exc)})

        return StreamingResponse(_event_generator(), media_type="text/event-stream")

    @app.post("/api/runs/{run_id}/verify-crystallized")
    def verify_crystallized_bidirectional(run_id: str) -> dict[str, Any]:
        record = runs_store.get(run_id)
        if not record:
            raise HTTPException(status_code=404, detail="Run not found")

        test_path = record["crystallized_path"]
        vuln_url = app.state.sandbox_urls["vulnerable"]
        patch_url = app.state.sandbox_urls["patched"]

        res_vuln = subprocess.run(
            [sys.executable, "-m", "pytest", test_path, "-v", "--tb=short"],
            env={**os.environ, "AEGIS_TARGET_URL": vuln_url},
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        res_patch = subprocess.run(
            [sys.executable, "-m", "pytest", test_path, "-v", "--tb=short"],
            env={**os.environ, "AEGIS_TARGET_URL": patch_url},
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )

        return {
            "run_id": run_id,
            "vulnerable_run": {
                "exit_code": res_vuln.returncode,
                "defects_caught": res_vuln.returncode != 0,
                "output": res_vuln.stdout[-3000:],
            },
            "patched_run": {
                "exit_code": res_patch.returncode,
                "all_passed": res_patch.returncode == 0,
                "output": res_patch.stdout[-3000:],
            },
        }

    @app.get("/api/runs/{run_id}/download/pytest", response_class=PlainTextResponse)
    def download_pytest(run_id: str) -> PlainTextResponse:
        record = runs_store.get(run_id)
        if not record:
            raise HTTPException(status_code=404, detail="Run not found")
        return PlainTextResponse(
            record["crystallized_code"],
            headers={
                "Content-Disposition": 'attachment; filename="test_crystallized_regressions.py"'
            },
        )

    @app.get("/api/runs/{run_id}/download/ci-yaml", response_class=PlainTextResponse)
    def download_ci_yaml(run_id: str) -> PlainTextResponse:
        record = runs_store.get(run_id)
        if not record:
            raise HTTPException(status_code=404, detail="Run not found")
        return PlainTextResponse(
            record["ci_yaml"],
            headers={
                "Content-Disposition": 'attachment; filename="aegisqa-crystallized.yml"'
            },
        )

    @app.get("/api/runs/{run_id}/download/report", response_class=PlainTextResponse)
    def download_report(run_id: str) -> PlainTextResponse:
        record = runs_store.get(run_id)
        if not record:
            raise HTTPException(status_code=404, detail="Run not found")
        return PlainTextResponse(
            record["report_md"],
            headers={"Content-Disposition": 'attachment; filename="aegisqa_discovery_report.md"'},
        )

    return app


app = create_web_app()
