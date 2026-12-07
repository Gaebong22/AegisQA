"""AegisQA Phase 2 End-to-End Dual-Brain Pipeline CLI.

Flow:
1. Fetch OpenAPI spec from an SSRF-allowlisted target via MCP tool primitive.
2. Compile machine-verifiable security & FinTech invariants (Gemini API or mock).
3. Execute Red-Team probes + 3x independent reproducibility verification.
4. Auto-crystallize ONLY 3/3 confirmed findings into a zero-LLM-cost pytest file.
5. Generate evidence-grounded JSON + Markdown triage reports.

Example:
    python -m agent.pipeline --target http://127.0.0.1:8001 --provider gemini
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

from agent.crystallizer import crystallize_findings_to_pytest
from agent.explorer import evaluate_invariants
from agent.invariant_compiler import compile_invariants
from agent.triage import generate_triage, write_discovery_reports
from mcp_server.aegis_mcp import fetch_openapi_spec


def run_phase2_pipeline(
    target_url: str,
    provider: str = "auto",
    model: str | None = None,
    repro_runs: int = 3,
    out_tests: Path = Path("crystallized_tests/test_crystallized_regressions.py"),
    out_dir: Path = Path("reports"),
) -> dict[str, Any]:
    openapi_spec = fetch_openapi_spec(target_url)
    plan, compiler_provider = compile_invariants(openapi_spec, provider=provider, model=model)
    evaluated = evaluate_invariants(target_url, plan.invariants, repro_runs=repro_runs)
    crystallized_path, crystallized_count = crystallize_findings_to_pytest(
        evaluated,
        out_path=out_tests,
        provider_used=compiler_provider,
    )
    triage, triage_provider = generate_triage(evaluated, provider=provider, model=model)
    json_path, md_path = write_discovery_reports(
        target_url=target_url,
        compiler_provider=compiler_provider,
        triage_provider=triage_provider,
        findings=evaluated,
        triage=triage,
        crystallized_path=crystallized_path,
        crystallized_count=crystallized_count,
        out_dir=out_dir,
    )

    confirmed_count = sum(1 for f in evaluated if f.status == "CONFIRMED")
    return {
        "compiler_provider": compiler_provider,
        "triage_provider": triage_provider,
        "total_invariants": len(evaluated),
        "confirmed_count": confirmed_count,
        "crystallized_count": crystallized_count,
        "crystallized_path": crystallized_path,
        "json_report": json_path,
        "md_report": md_path,
        "overall_risk": triage.overall_risk,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AegisQA Phase 2 Gemini Agent & Auto-Crystallizer")
    parser.add_argument("--target", required=True, help="Allowlisted target URL (e.g. http://127.0.0.1:8001)")
    parser.add_argument(
        "--provider",
        choices=["auto", "gemini", "mock"],
        default="auto",
        help="LLM provider: auto (uses Gemini if GEMINI_API_KEY is set), gemini, or mock",
    )
    parser.add_argument("--model", default=None, help="Override Gemini model (default: gemini-3.5-flash-lite)")
    parser.add_argument("--repro-runs", type=int, default=3, help="Reproducibility runs per finding (default: 3)")
    parser.add_argument(
        "--out-tests",
        type=Path,
        default=Path("crystallized_tests/test_crystallized_regressions.py"),
        help="Destination path for auto-crystallized pytest file",
    )
    parser.add_argument("--out-dir", type=Path, default=Path("reports"), help="Report output directory")
    args = parser.parse_args(argv)

    summary = run_phase2_pipeline(
        target_url=args.target,
        provider=args.provider,
        model=args.model,
        repro_runs=args.repro_runs,
        out_tests=args.out_tests,
        out_dir=args.out_dir,
    )
    print(f"[AegisQA Phase 2] Compiler: {summary['compiler_provider']}")
    print(
        f"[AegisQA Phase 2] Invariants: {summary['total_invariants']} | "
        f"Confirmed (3/3): {summary['confirmed_count']} | "
        f"Crystallized Tests: {summary['crystallized_count']}"
    )
    print(f"[AegisQA Phase 2] Overall Risk: {summary['overall_risk']}")
    print(f"[AegisQA Phase 2] Crystallized File: {summary['crystallized_path']}")
    print(f"[AegisQA Phase 2] Reports: {summary['json_report']}, {summary['md_report']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
