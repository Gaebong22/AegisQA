"""Evidence-Grounded AI Triage & Discovery Report Generator (JSON + Markdown)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from agent.gemini_client import GeminiQAClient, get_gemini_api_key
from agent.schemas import EvaluatedInvariant, RemediationItem, TriageSummary

DEFAULT_REMEDIATIONS: dict[str, str] = {
    "OWASP_API1_IDOR": "Enforce server-side object ownership checks (`resource.user_id == current_user.id`) on every read/write endpoint.",
    "OWASP_API5_BFLA": "Require explicit role-based authorization (`role == 'admin'`) via shared FastAPI dependency guards.",
    "OWASP_API2_AUTH": "Pin allowed JWT algorithms (`HS256` only), reject `alg: none`, and verify constant-time HMAC signatures + `exp`.",
    "FINTECH_BOUNDARY": "Reject non-positive amounts (`amount <= 0`) at both Pydantic schema validation and domain service layers.",
    "FINTECH_IDEMPOTENCY": "Wrap balance mutations in atomic locks/transactions and cache responses per `(user_id, Idempotency-Key)`.",
    "OWASP_API4_RATE_LIMIT": "Apply sliding-window rate limiting per account/IP and return HTTP 429 on repeated authentication failures.",
    "INPUT_VALIDATION": "Validate and reject dangerous script/SQL patterns in user-controlled text fields and enforce output encoding.",
}


def build_deterministic_triage(findings: list[EvaluatedInvariant]) -> TriageSummary:
    confirmed = [f for f in findings if f.status == "CONFIRMED"]
    if not confirmed:
        return TriageSummary(
            overall_risk="NONE",
            executive_summary=(
                "All evaluated security and FinTech invariants held under verification. "
                "Zero confirmed defects were detected."
            ),
            remediations=[],
        )

    severities = {f.invariant.severity for f in confirmed}
    overall = (
        "CRITICAL"
        if "CRITICAL" in severities
        else "HIGH"
        if "HIGH" in severities
        else "MEDIUM"
        if "MEDIUM" in severities
        else "LOW"
    )
    remediations = [
        RemediationItem(
            invariant_id=f.invariant.invariant_id,
            remediation=DEFAULT_REMEDIATIONS.get(
                f.invariant.category, "Enforce invariant validation on the server."
            ),
        )
        for f in confirmed
    ]
    return TriageSummary(
        overall_risk=overall,
        executive_summary=(
            f"Discovered and 3/3-verified {len(confirmed)} confirmed violation(s) "
            f"out of {len(findings)} compiled invariant(s). Every confirmed finding "
            "has been auto-crystallized into a deterministic zero-LLM pytest regression test."
        ),
        remediations=remediations,
    )


def generate_triage(
    findings: list[EvaluatedInvariant],
    provider: str = "auto",
    model: str | None = None,
) -> tuple[TriageSummary, str]:
    normalized = provider.strip().lower()
    use_gemini = normalized == "gemini" or (normalized == "auto" and get_gemini_api_key() is not None)
    if use_gemini:
        client = GeminiQAClient(model=model)
        return client.triage_findings(findings), f"gemini:{client.model}"
    return build_deterministic_triage(findings), "mock:deterministic-triage"


def write_discovery_reports(
    target_url: str,
    compiler_provider: str,
    triage_provider: str,
    findings: list[EvaluatedInvariant],
    triage: TriageSummary,
    crystallized_path: Path,
    crystallized_count: int,
    out_dir: Path,
) -> tuple[Path, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "phase2_discovery_report.json"
    md_path = out_dir / "phase2_discovery_report.md"

    confirmed = [f for f in findings if f.status == "CONFIRMED"]
    flaky = [f for f in findings if f.status == "FLAKY_REJECTED"]
    passed = [f for f in findings if f.status == "PASSED"]
    remediation_map = {r.invariant_id: r.remediation for r in triage.remediations}

    payload: dict[str, Any] = {
        "target_url": target_url,
        "compiler_provider": compiler_provider,
        "triage_provider": triage_provider,
        "overall_risk": triage.overall_risk,
        "executive_summary": triage.executive_summary,
        "counts": {
            "total_invariants": len(findings),
            "confirmed": len(confirmed),
            "flaky_rejected": len(flaky),
            "passed": len(passed),
            "crystallized_tests": crystallized_count,
        },
        "crystallized_test_file": str(crystallized_path),
        "remediations": remediation_map,
        "findings": [f.model_dump() for f in findings],
    }
    json_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")

    lines = [
        f"# AegisQA Phase 2 — Discovery & Auto-Crystallization Report (Risk: {triage.overall_risk})",
        "",
        f"- **Target**: `{target_url}`",
        f"- **Invariant Compiler**: `{compiler_provider}`",
        f"- **Triage Engine**: `{triage_provider}`",
        f"- **Crystallized Pytest Suite**: `{crystallized_path}` (`{crystallized_count}` zero-LLM tests)",
        "",
        "## Executive Summary",
        triage.executive_summary,
        "",
        "## Verification Metrics",
        f"- Total compiled invariants: `{len(findings)}`",
        f"- Confirmed findings (3/3 zero-flake verified): `{len(confirmed)}`",
        f"- Flaky / non-reproducible rejected: `{len(flaky)}`",
        f"- Passed invariants: `{len(passed)}`",
        "",
        "## Invariant Results",
        "| ID | Category | Severity | Status | Repro | Observed Evidence |",
        "|---|---|---|---|---|---|",
    ]
    for f in findings:
        sample = f.attempts[0].observed_summary if f.attempts else "-"
        repro = f"{f.reproduced_count}/{f.total_attempts}"
        lines.append(
            f"| `{f.invariant.invariant_id}` | `{f.invariant.category}` | `{f.invariant.severity}` | "
            f"**{f.status}** | `{repro}` | {sample} |"
        )

    if confirmed:
        lines.extend(["", "## Recommended Remediations"])
        for f in confirmed:
            inv_id = f.invariant.invariant_id
            advice = remediation_map.get(
                inv_id,
                DEFAULT_REMEDIATIONS.get(f.invariant.category, "Fix server-side validation."),
            )
            lines.append(f"- **`{inv_id}` ({f.invariant.title})**: {advice}")

    md_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return json_path, md_path
