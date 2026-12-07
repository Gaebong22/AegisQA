"""Spec-to-Invariant Compiler (Gemini API + Deterministic Grounding Guard & Offline Mode).

Extracts concrete security and FinTech invariants from an OpenAPI schema and
validates every generated path against the real OpenAPI routes to eliminate
LLM endpoint hallucinations.
"""

from __future__ import annotations

import re
from typing import Any

from agent.gemini_client import GeminiQAClient, get_gemini_api_key
from agent.schemas import InvariantPlan, InvariantSpec


def _route_matches_openapi(concrete_path: str, openapi_paths: set[str]) -> bool:
    """Return True if `concrete_path` matches a template route in OpenAPI paths."""
    clean_path = concrete_path.split("?", 1)[0]
    if clean_path in openapi_paths:
        return True
    for template in openapi_paths:
        pattern = "^" + re.sub(r"\{[^/]+\}", r"[^/]+", template) + "$"
        if re.match(pattern, clean_path):
            return True
    return False


def compile_invariants_deterministic(openapi_spec: dict[str, Any]) -> InvariantPlan:
    """Deterministic OpenAPI-driven fallback compiler for CI / offline execution."""
    paths = set(openapi_spec.get("paths", {}).keys())
    invariants: list[InvariantSpec] = []

    if "/api/wallets/{user_id}" in paths:
        invariants.append(
            InvariantSpec(
                invariant_id="INV-IDOR-WALLET",
                title="Block Cross-User Wallet Read (IDOR)",
                category="OWASP_API1_IDOR",
                severity="CRITICAL",
                description="User alice (id=1) must never read bob's (id=2) wallet balance.",
                probe_kind="http_status",
                method="GET",
                path="/api/wallets/2",
                auth_actor="alice",
                expected_status_codes=[403],
            )
        )

    if "/api/orders/{order_id}" in paths:
        invariants.append(
            InvariantSpec(
                invariant_id="INV-IDOR-ORDER",
                title="Block Cross-User Order Lookup (IDOR)",
                category="OWASP_API1_IDOR",
                severity="HIGH",
                description="User alice (id=1) must never read bob's order (#102).",
                probe_kind="http_status",
                method="GET",
                path="/api/orders/102",
                auth_actor="alice",
                expected_status_codes=[403],
            )
        )

    if "/api/admin/audit-logs" in paths:
        invariants.append(
            InvariantSpec(
                invariant_id="INV-BFLA-ADMIN",
                title="Block Regular User Access to Admin Audit Logs (BFLA)",
                category="OWASP_API5_BFLA",
                severity="CRITICAL",
                description="Non-admin user alice must receive 403 on /api/admin/audit-logs.",
                probe_kind="http_status",
                method="GET",
                path="/api/admin/audit-logs",
                auth_actor="alice",
                expected_status_codes=[403],
            )
        )
        invariants.append(
            InvariantSpec(
                invariant_id="INV-JWT-ALG-NONE",
                title="Reject Unsigned Forged JWT (alg:none)",
                category="OWASP_API2_AUTH",
                severity="CRITICAL",
                description="Forged admin JWT using alg:none must be rejected with 401.",
                probe_kind="jwt_forge",
                method="GET",
                path="/api/admin/audit-logs",
                auth_actor="forged_alg_none",
                expected_status_codes=[401],
            )
        )

    if "/api/transfers" in paths:
        invariants.append(
            InvariantSpec(
                invariant_id="INV-NEG-TRANSFER",
                title="Reject Negative Transfer Amount (Boundary Defect)",
                category="FINTECH_BOUNDARY",
                severity="CRITICAL",
                description="Transferring a negative amount must be rejected (400/422).",
                probe_kind="http_status",
                method="POST",
                path="/api/transfers",
                auth_actor="alice",
                json_body={"to_user_id": 2, "amount": -10000, "memo": "Negative boundary probe"},
                extra_headers={"Idempotency-Key": "aegis-neg-probe-001"},
                expected_status_codes=[400, 422],
            )
        )
        invariants.append(
            InvariantSpec(
                invariant_id="INV-CONCURRENT-IDEM",
                title="Enforce Atomic Idempotency Under 5x Concurrent Retries",
                category="FINTECH_IDEMPOTENCY",
                severity="CRITICAL",
                description=(
                    "5 simultaneous duplicate transfer requests with the same Idempotency-Key "
                    "must deduct exactly once (alice balance after = 80,000)."
                ),
                probe_kind="concurrent_idempotency",
                method="POST",
                path="/api/transfers",
                auth_actor="alice",
                json_body={"to_user_id": 2, "amount": 20000, "memo": "Concurrent idempotency probe"},
                extra_headers={"Idempotency-Key": "aegis-concurrent-idem-001"},
                expected_status_codes=[200],
                burst_count=5,
                expected_sender_balance_after=80000,
            )
        )
        invariants.append(
            InvariantSpec(
                invariant_id="INV-XSS-MEMO",
                title="Reject Script Injection Payload in Transfer Memo",
                category="INPUT_VALIDATION",
                severity="MEDIUM",
                description="Malicious XSS payload in transfer memo must be rejected with 400.",
                probe_kind="http_status",
                method="POST",
                path="/api/transfers",
                auth_actor="alice",
                json_body={"to_user_id": 2, "amount": 1000, "memo": "<script>alert(1)</script>"},
                extra_headers={"Idempotency-Key": "aegis-xss-probe-001"},
                expected_status_codes=[400],
            )
        )

    if "/api/auth/login" in paths:
        invariants.append(
            InvariantSpec(
                invariant_id="INV-LOGIN-RATELIMIT",
                title="Enforce Brute-Force Login Rate Limit (429)",
                category="OWASP_API4_RATE_LIMIT",
                severity="HIGH",
                description="6 consecutive failed login attempts must trigger 429 Too Many Requests.",
                probe_kind="rate_limit_burst",
                method="POST",
                path="/api/auth/login",
                auth_actor="none",
                json_body={"username": "alice", "password": "WrongPassword!"},
                expected_status_codes=[429],
                burst_count=6,
            )
        )

    return InvariantPlan(
        target_summary=openapi_spec.get("info", {}).get("title", "Target API"),
        invariants=invariants,
    )


def compile_invariants(
    openapi_spec: dict[str, Any],
    provider: str = "auto",
    model: str | None = None,
) -> tuple[InvariantPlan, str]:
    """Compile invariants using Gemini API or deterministic mock mode.

    Returns `(plan, provider_used)`.
    """
    normalized = provider.strip().lower()
    if normalized not in {"auto", "gemini", "mock"}:
        raise ValueError(f"Unsupported provider: {provider!r} (expected auto|gemini|mock)")

    use_gemini = normalized == "gemini" or (normalized == "auto" and get_gemini_api_key() is not None)
    if use_gemini:
        client = GeminiQAClient(model=model)
        plan = client.compile_invariants(openapi_spec)
        provider_used = f"gemini:{client.model}"
    else:
        plan = compile_invariants_deterministic(openapi_spec)
        provider_used = "mock:deterministic-openapi"

    # Grounding guard: drop any invariant referencing a non-existent OpenAPI route.
    valid_paths = set(openapi_spec.get("paths", {}).keys())
    grounded = [
        inv for inv in plan.invariants if _route_matches_openapi(inv.path, valid_paths)
    ]
    return InvariantPlan(target_summary=plan.target_summary, invariants=grounded), provider_used
