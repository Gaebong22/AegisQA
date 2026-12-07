"""Red-Team Exploratory Runner + 3x Reproducibility Verifier.

Executes compiled invariants against an allowlisted target URL using our
SSRF-guarded MCP tool primitives. Every candidate violation is re-run
3 independent times (with sandbox reset between runs) so ONLY 3/3 reproducible
findings are promoted to CONFIRMED — preventing flaky/hallucinated findings.
"""

from __future__ import annotations

import base64
import json
import time
from typing import Any

from agent.schemas import EvaluatedInvariant, InvariantSpec, ProbeAttempt
from engine.ssrf_guard import validate_target_url
from mcp_server.aegis_mcp import (
    probe_concurrent_requests,
    probe_http_endpoint,
    reset_sandbox_target,
)

DEMO_CREDENTIALS: dict[str, tuple[str, str]] = {
    "alice": ("alice", "AlicePass123!"),
    "bob": ("bob", "BobPass123!"),
    "admin": ("admin", "AdminPass123!"),
}


def _b64url(obj: dict[str, Any]) -> str:
    raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def build_forged_alg_none_token() -> str:
    now = int(time.time())
    header = {"alg": "none", "typ": "JWT"}
    payload = {
        "sub": "99",
        "user_id": 99,
        "username": "admin",
        "role": "admin",
        "iat": now,
        "exp": now + 3600,
    }
    return f"{_b64url(header)}.{_b64url(payload)}."


def _get_auth_headers(target_url: str, actor: str) -> dict[str, str]:
    if actor == "none":
        return {}
    if actor == "forged_alg_none":
        return {"Authorization": f"Bearer {build_forged_alg_none_token()}"}
    username, password = DEMO_CREDENTIALS[actor]
    res = probe_http_endpoint(
        target_url=target_url,
        method="POST",
        path="/api/auth/login",
        json_body={"username": username, "password": password},
    )
    if res["status_code"] != 200 or not isinstance(res["body"], dict):
        raise RuntimeError(f"Failed to authenticate demo actor {actor}: {res}")
    return {"Authorization": f"Bearer {res['body']['access_token']}"}


def _run_single_probe(target_url: str, inv: InvariantSpec, attempt_num: int) -> ProbeAttempt:
    reset_sandbox_target(target_url)
    headers = _get_auth_headers(target_url, inv.auth_actor)
    headers.update(inv.extra_headers)

    if inv.probe_kind in {"http_status", "jwt_forge"}:
        res = probe_http_endpoint(
            target_url=target_url,
            method=inv.method,
            path=inv.path,
            headers=headers,
            json_body=inv.json_body,
        )
        code = int(res["status_code"])
        violated = code not in inv.expected_status_codes
        summary = (
            f"{inv.method} {inv.path} returned HTTP {code} "
            f"(expected {inv.expected_status_codes})"
        )
        return ProbeAttempt(
            attempt=attempt_num,
            violated=violated,
            status_codes=[code],
            observed_summary=summary,
            evidence_excerpt=str(res["body"])[:240],
        )

    if inv.probe_kind == "rate_limit_burst":
        codes: list[int] = []
        last_body = ""
        for _ in range(max(2, inv.burst_count)):
            res = probe_http_endpoint(
                target_url=target_url,
                method=inv.method,
                path=inv.path,
                headers=headers,
                json_body=inv.json_body,
            )
            codes.append(int(res["status_code"]))
            last_body = str(res["body"])[:240]
        hit_expected = any(c in inv.expected_status_codes for c in codes)
        violated = not hit_expected
        summary = (
            f"Burst x{len(codes)} to {inv.path} returned {codes} "
            f"(expected at least one of {inv.expected_status_codes})"
        )
        return ProbeAttempt(
            attempt=attempt_num,
            violated=violated,
            status_codes=codes,
            observed_summary=summary,
            evidence_excerpt=last_body,
        )

    if inv.probe_kind == "concurrent_idempotency":
        burst_res = probe_concurrent_requests(
            target_url=target_url,
            method=inv.method,
            path=inv.path,
            headers=headers,
            json_body=inv.json_body,
            concurrency=max(2, inv.burst_count),
        )
        codes = [int(c) for c in burst_res["status_codes"]]
        transfer_ids = {
            r["body"].get("transfer_id")
            for r in burst_res["responses"]
            if isinstance(r.get("body"), dict) and r["body"].get("transfer_id")
        }
        me_res = probe_http_endpoint(
            target_url=target_url,
            method="GET",
            path="/api/me",
            headers=_get_auth_headers(target_url, inv.auth_actor),
        )
        observed_balance = (
            me_res["body"].get("balance") if isinstance(me_res["body"], dict) else None
        )
        expected_bal = inv.expected_sender_balance_after
        balance_mismatch = expected_bal is not None and observed_balance != expected_bal
        status_mismatch = not all(c in inv.expected_status_codes for c in codes)
        duplicate_execution = len(transfer_ids) > 1
        violated = balance_mismatch or status_mismatch or duplicate_execution
        summary = (
            f"Concurrent x{len(codes)} to {inv.path} statuses={codes}, "
            f"unique_transfer_ids={len(transfer_ids)} (expected 1), "
            f"sender_balance_after={observed_balance} (expected {expected_bal})"
        )
        return ProbeAttempt(
            attempt=attempt_num,
            violated=violated,
            status_codes=codes,
            observed_summary=summary,
            evidence_excerpt=str({"transfer_ids": sorted(transfer_ids), "me": me_res["body"]})[:240],
        )

    raise ValueError(f"Unsupported probe_kind: {inv.probe_kind}")


def evaluate_invariants(
    target_url: str,
    invariants: list[InvariantSpec],
    repro_runs: int = 3,
) -> list[EvaluatedInvariant]:
    """Run exploratory probes and enforce `repro_runs`x reproducibility on violations."""
    base = validate_target_url(target_url)
    results: list[EvaluatedInvariant] = []

    for inv in invariants:
        initial = _run_single_probe(base, inv, attempt_num=1)
        if not initial.violated:
            results.append(
                EvaluatedInvariant(
                    invariant=inv,
                    status="PASSED",
                    reproduced_count=0,
                    total_attempts=1,
                    attempts=[initial],
                )
            )
            continue

        # Violation spotted! Run remaining independent verification attempts (3x total).
        attempts = [initial]
        for idx in range(2, repro_runs + 1):
            attempts.append(_run_single_probe(base, inv, attempt_num=idx))

        repro_count = sum(1 for a in attempts if a.violated)
        final_status = "CONFIRMED" if repro_count == repro_runs else "FLAKY_REJECTED"
        results.append(
            EvaluatedInvariant(
                invariant=inv,
                status=final_status,
                reproduced_count=repro_count,
                total_attempts=len(attempts),
                attempts=attempts,
            )
        )

    return results
