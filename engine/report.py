"""Structured JSON and Markdown QA Gate report generator."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def write_policy_reports(result: dict[str, Any], out_dir: Path) -> tuple[Path, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "policy_report.json"
    md_path = out_dir / "policy_report.md"

    json_path.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")

    fw = result["firewall_summary"]
    ids = result["ids_summary"]
    status_label = "PASS" if result["gate_passed"] else "FAIL"

    lines = [
        f"# AegisQA Mode B — Security Policy & Log QA Report ({status_label})",
        "",
        f"- **Policy Version**: `{result['policy_version']}`",
        f"- **Environment**: `{result['environment']}`",
        f"- **Overall QA Gate**: **{status_label}**",
        "",
        "## 1. Firewall Policy Verification (UFW)",
        f"- Total log events evaluated: `{fw['total_events']}`",
        f"- Matched rules: `{fw['matched_events']}`",
        f"- Security violations (expected BLOCK, observed ALLOW): `{len(fw['security_violations'])}`",
        f"- Availability regressions (expected ALLOW, observed BLOCK): `{len(fw['availability_regressions'])}`",
        "",
        "## 2. IDS Detection Quality (Suricata EVE JSON)",
        f"- True Positives (TP): `{ids['total_tp']}`",
        f"- False Positives (FP): `{ids['total_fp']}`",
        f"- False Negatives (FN): `{ids['total_fn']}`",
        f"- Precision: `{ids['precision']:.4f}` (min `{ids['min_precision']:.2f}`)",
        f"- Recall: `{ids['recall']:.4f}` (min `{ids['min_recall']:.2f}`)",
        "",
        "### Per-Signature Breakdown",
        "| SID | Name | Expected TP | Observed TP | Observed FP | Missed (FN) | Pass |",
        "|---|---|---:|---:|---:|---:|---|",
    ]
    for item in ids["signatures"]:
        lines.append(
            f"| {item['sid']} | {item['name']} | {item['expected_tp']} | "
            f"{item['observed_tp']} | {item['observed_fp']} | {item['missed_fn']} | "
            f"{'PASS' if item['passed'] else 'FAIL'} |"
        )

    if fw["security_violations"] or fw["availability_regressions"]:
        lines.extend(["", "## 3. Detected Firewall Discrepancies"])
        for v in fw["security_violations"]:
            lines.append(f"- **[SECURITY VIOLATION]** `{v['rule_id']}`: {v['detail']}")
        for r in fw["availability_regressions"]:
            lines.append(f"- **[AVAILABILITY REGRESSION]** `{r['rule_id']}`: {r['detail']}")

    md_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return json_path, md_path
