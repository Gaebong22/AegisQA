"""Pydantic data models for AegisQA Phase 2 Invariants, Findings, and Triage."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

InvariantCategory = Literal[
    "OWASP_API1_IDOR",
    "OWASP_API2_AUTH",
    "OWASP_API4_RATE_LIMIT",
    "OWASP_API5_BFLA",
    "FINTECH_BOUNDARY",
    "FINTECH_IDEMPOTENCY",
    "INPUT_VALIDATION",
]

SeverityLevel = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]

ProbeKind = Literal[
    "http_status",
    "jwt_forge",
    "concurrent_idempotency",
    "rate_limit_burst",
]

ActorKind = Literal["none", "alice", "bob", "admin", "forged_alg_none"]


class InvariantSpec(BaseModel):
    """A single machine-verifiable security or business invariant compiled from OpenAPI."""

    invariant_id: str = Field(..., description="Unique identifier, e.g. INV-IDOR-WALLET")
    title: str
    category: InvariantCategory
    severity: SeverityLevel
    description: str
    probe_kind: ProbeKind
    method: Literal["GET", "POST", "PUT", "DELETE"]
    path: str = Field(..., description="Concrete request path, e.g. /api/wallets/2")
    auth_actor: ActorKind = "alice"
    json_body: dict[str, Any] | None = None
    extra_headers: dict[str, str] = Field(default_factory=dict)
    expected_status_codes: list[int] = Field(
        ..., description="Allowed HTTP status codes when the invariant holds"
    )
    burst_count: int = Field(default=1, ge=1, le=20)
    expected_sender_balance_after: int | None = None


class InvariantPlan(BaseModel):
    """Structured output schema for the Gemini Spec-to-Invariant Compiler."""

    target_summary: str
    invariants: list[InvariantSpec]


class ProbeAttempt(BaseModel):
    """Evidence captured from one independent probe execution."""

    attempt: int
    violated: bool
    status_codes: list[int]
    observed_summary: str
    evidence_excerpt: str = ""


class EvaluatedInvariant(BaseModel):
    """Result after initial probe + 3x reproducibility verification."""

    invariant: InvariantSpec
    status: Literal["PASSED", "CONFIRMED", "FLAKY_REJECTED"]
    reproduced_count: int
    total_attempts: int
    attempts: list[ProbeAttempt]


class RemediationItem(BaseModel):
    invariant_id: str
    remediation: str


class TriageSummary(BaseModel):
    """Structured output schema for Gemini evidence-grounded finding triage."""

    overall_risk: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"]
    executive_summary: str
    remediations: list[RemediationItem] = Field(default_factory=list)
