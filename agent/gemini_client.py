"""Google Gemini API client wrapper using the official `google-genai` SDK.

Uses structured Pydantic outputs (`response_schema`) so every model call returns
strictly validated JSON schemas with low temperature for QA reliability.
"""

from __future__ import annotations

import json
import os
from typing import Any

from dotenv import load_dotenv
from google import genai
from google.genai import types

from agent.schemas import EvaluatedInvariant, InvariantPlan, TriageSummary

load_dotenv()

DEFAULT_GEMINI_MODEL = "gemini-3.5-flash-lite"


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
            "3. Keep IDs uppercase with hyphens (e.g. INV-IDOR-WALLET).\n\n"
            f"OpenAPI Paths JSON:\n{json.dumps(compact_paths, ensure_ascii=False)}"
        )

        response = self.client.models.generate_content(
            model=self.model,
            contents=prompt,
            config=types.GenerateContentConfig(
                temperature=0.1,
                response_mime_type="application/json",
                response_schema=InvariantPlan,
            ),
        )
        if response.parsed is not None and isinstance(response.parsed, InvariantPlan):
            return response.parsed
        return InvariantPlan.model_validate_json(response.text)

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

        response = self.client.models.generate_content(
            model=self.model,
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
