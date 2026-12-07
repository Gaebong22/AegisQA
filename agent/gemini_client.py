"""Google Gemini API client wrapper using the official `google-genai` SDK.

Uses structured Pydantic outputs (`response_schema`) so every model call returns
strictly validated JSON schemas with low temperature for QA reliability.
"""

from __future__ import annotations

import json
import os
import time
from typing import Any

from dotenv import load_dotenv
from google import genai
from google.genai import types
from pydantic import BaseModel, Field

from agent.schemas import (
    ActorKind,
    EvaluatedInvariant,
    InvariantCategory,
    InvariantPlan,
    InvariantSpec,
    ProbeKind,
    SeverityLevel,
    TriageSummary,
)

load_dotenv()

DEFAULT_GEMINI_MODEL = "gemini-3.5-flash-lite"
FALLBACK_GEMINI_MODELS = ("gemini-3.8-flash", "gemini-4-hydrogen")


class _HeaderKV(BaseModel):
    key: str
    value: str


class _GeminiInvariantItem(BaseModel):
    """Gemini Developer API compatible schema (no free-form dict / additionalProperties)."""

    invariant_id: str
    title: str
    category: InvariantCategory
    severity: SeverityLevel
    description: str
    probe_kind: ProbeKind
    method: str
    path: str
    auth_actor: ActorKind = "alice"
    json_body_json: str | None = Field(
        default=None,
        description='JSON-encoded request body string (e.g. \'{"to_user_id": 2, "amount": -10000, "memo": "neg"}\') or null',
    )
    extra_headers: list[_HeaderKV] = Field(default_factory=list)
    expected_status_codes: list[int]
    burst_count: int = 1
    expected_sender_balance_after: int | None = None


class _GeminiInvariantPlan(BaseModel):
    target_summary: str
    invariants: list[_GeminiInvariantItem]


def get_gemini_api_key() -> str | None:
    key = os.getenv("GEMINI_API_KEY", "").strip()
    if not key or key == "your-gemini-api-key-here":
        return None
    return key


def get_gemini_model() -> str:
    return os.getenv("GEMINI_MODEL", DEFAULT_GEMINI_MODEL).strip() or DEFAULT_GEMINI_MODEL


class GeminiQAClient:
    """Thin wrapper over `google.genai.Client` tailored for AegisQA structured tasks."""

    def __init__(self, api_key: str | None = None, model: str | None = None) -> None:
        resolved_key = api_key or get_gemini_api_key()
        if not resolved_key:
            raise RuntimeError(
                "GEMINI_API_KEY is not configured. Set GEMINI_API_KEY in your environment "
                "or .env file, or run with `--provider mock` for offline deterministic mode."
            )
        self.model = model or get_gemini_model()
        self.client = genai.Client(api_key=resolved_key)

    def _generate_with_retry(self, contents: str, config: types.GenerateContentConfig) -> Any:
        """Call Gemini API with exponential backoff and automatic fallback model on 503/429."""
        candidate_models: list[str] = [self.model]
        for fb in FALLBACK_GEMINI_MODELS:
            if fb not in candidate_models:
                candidate_models.append(fb)

        last_exc: Exception | None = None
        for idx, model_name in enumerate(candidate_models):
            max_attempts = 2 if idx == 0 else 1
            for attempt in range(max_attempts):
                try:
                    resp = self.client.models.generate_content(
                        model=model_name,
                        contents=contents,
                        config=config,
                    )
                    self.model = model_name
                    return resp
                except Exception as exc:
                    last_exc = exc
                    msg = str(exc)
                    is_transient = any(
                        tok in msg for tok in ("503", "UNAVAILABLE", "429", "RESOURCE_EXHAUSTED")
                    )
                    if not is_transient:
                        raise
                    if attempt + 1 < max_attempts:
                        time.sleep(1.5 * (attempt + 1))
        assert last_exc is not None
        raise last_exc

    def compile_invariants(self, openapi_spec: dict[str, Any]) -> InvariantPlan:
        """Compile concrete security & FinTech invariants directly from an OpenAPI schema."""
        compact_paths = {
            path: {
                method: {
                    "summary": op.get("summary", ""),
                    "parameters": op.get("parameters", []),
                    "requestBody": bool(op.get("requestBody")),
                }
                for method, op in methods.items()
                if method.lower() in {"get", "post", "put", "delete"}
            }
            for path, methods in openapi_spec.get("paths", {}).items()
        }

        prompt = (
            "You are a Principal Security QA & FinTech SDET Architect.\n"
            "Given the following OpenAPI endpoint specification for a sandbox FinTech & Auth API, "
            "compile a focused list of concrete, machine-verifiable security and business invariants.\n\n"
            "Known sandbox demo accounts:\n"
            "- alice: user_id=1, role=user, initial_balance=100000, owns order_id=101\n"
            "- bob: user_id=2, role=user, initial_balance=50000, owns order_id=102\n"
            "- admin: user_id=99, role=admin\n\n"
            "Rules:\n"
            "1. Only target paths that genuinely exist in the OpenAPI schema (instantiate path params like 2 or 102).\n"
            "2. Include concrete adversarial probes covering:\n"
            "   - OWASP_API1_IDOR (alice reading bob's wallet /api/wallets/2 and order /api/orders/102 -> expected [403])\n"
            "   - OWASP_API5_BFLA (alice reading /api/admin/audit-logs -> expected [403])\n"
            "   - OWASP_API2_AUTH (forged_alg_none actor accessing /api/admin/audit-logs -> probe_kind='jwt_forge', expected [401])\n"
            "   - FINTECH_BOUNDARY (POST /api/transfers with amount -10000 -> expected [400, 422])\n"
            "   - FINTECH_IDEMPOTENCY (POST /api/transfers with burst_count=5, amount=20000, to_user_id=2, "
            "     Idempotency-Key header -> probe_kind='concurrent_idempotency', expected [200], expected_sender_balance_after=80000)\n"
            "   - OWASP_API4_RATE_LIMIT (POST /api/auth/login with bad password, burst_count=6 -> probe_kind='rate_limit_burst', expected [429])\n"
            "   - INPUT_VALIDATION (POST /api/transfers with XSS memo '<script>alert(1)</script>' -> expected [400])\n"
            "3. Keep IDs uppercase with hyphens (e.g. INV-IDOR-WALLET). "
            "Put request JSON body as a valid JSON string inside `json_body_json` (or null for GET), "
            "and headers as `extra_headers: [{\"key\": \"Idempotency-Key\", \"value\": \"...\"}]`.\n\n"
            f"OpenAPI Paths JSON:\n{json.dumps(compact_paths, ensure_ascii=False)}"
        )

        response = self._generate_with_retry(
            contents=prompt,
            config=types.GenerateContentConfig(
                temperature=0.1,
                response_mime_type="application/json",
                response_schema=_GeminiInvariantPlan,
            ),
        )
        raw_plan = (
            response.parsed
            if isinstance(response.parsed, _GeminiInvariantPlan)
            else _GeminiInvariantPlan.model_validate_json(response.text)
        )

        converted: list[InvariantSpec] = []
        for item in raw_plan.invariants:
            parsed_body: dict[str, Any] | None = None
            if item.json_body_json:
                try:
                    loaded = json.loads(item.json_body_json)
                    if isinstance(loaded, dict):
                        parsed_body = loaded
                except Exception:
                    parsed_body = None
            headers_dict = {kv.key: kv.value for kv in item.extra_headers if kv.key}
            method_upper = item.method.upper()
            if method_upper not in {"GET", "POST", "PUT", "DELETE"}:
                continue
            converted.append(
                InvariantSpec(
                    invariant_id=item.invariant_id,
                    title=item.title,
                    category=item.category,
                    severity=item.severity,
                    description=item.description,
                    probe_kind=item.probe_kind,
                    method=method_upper,  # type: ignore[arg-type]
                    path=item.path,
                    auth_actor=item.auth_actor,
                    json_body=parsed_body,
                    extra_headers=headers_dict,
                    expected_status_codes=item.expected_status_codes,
                    burst_count=max(1, min(item.burst_count, 20)),
                    expected_sender_balance_after=item.expected_sender_balance_after,
                )
            )
        return InvariantPlan(target_summary=raw_plan.target_summary, invariants=converted)

    def triage_findings(self, findings: list[EvaluatedInvariant]) -> TriageSummary:
        """Produce an evidence-grounded executive triage & remediation report."""
        confirmed = [f for f in findings if f.status == "CONFIRMED"]
        if not confirmed:
            return TriageSummary(
                overall_risk="NONE",
                executive_summary=(
                    "All compiled security and FinTech invariants held under verification. "
                    "Zero confirmed vulnerabilities or business logic regressions were observed."
                ),
                remediations=[],
            )

        evidence_payload = [
            {
                "invariant_id": f.invariant.invariant_id,
                "title": f.invariant.title,
                "category": f.invariant.category,
                "severity": f.invariant.severity,
                "method": f.invariant.method,
                "path": f.invariant.path,
                "reproduced": f"{f.reproduced_count}/{f.total_attempts}",
                "sample_evidence": f.attempts[0].observed_summary if f.attempts else "",
            }
            for f in confirmed
        ]

        prompt = (
            "You are a Lead Security QA Engineer writing an evidence-grounded triage report.\n"
            "Summarize the confirmed findings below strictly based on the observed evidence. "
            "Do NOT invent findings not present in the JSON. Provide actionable, concise remediation "
            "guidance for each invariant_id.\n\n"
            f"Confirmed Findings JSON:\n{json.dumps(evidence_payload, ensure_ascii=False, indent=2)}"
        )

        response = self._generate_with_retry(
            contents=prompt,
            config=types.GenerateContentConfig(
                temperature=0.2,
                response_mime_type="application/json",
                response_schema=TriageSummary,
            ),
        )
        if response.parsed is not None and isinstance(response.parsed, TriageSummary):
            return response.parsed
        return TriageSummary.model_validate_json(response.text)
