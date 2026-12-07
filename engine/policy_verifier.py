"""Mode B Deterministic Security Policy & Log Verifier.

Validates:
1. Firewall policy YAML against UFW kernel logs (ALLOW/BLOCK invariants).
2. IDS signature expectations against Suricata EVE JSON alert logs (TP/FP/FN,
   Precision, Recall).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

import yaml

from engine.report import write_policy_reports

UFW_LINE_RE = re.compile(
    r"\[UFW\s+(?P<action>ALLOW|BLOCK)\].*?"
    r"SRC=(?P<src>\S+)\s+DST=(?P<dst>\S+).*?"
    r"PROTO=(?P<proto>\S+)"
    r"(?:.*?DPT=(?P<dpt>\d+))?",
    re.IGNORECASE,
)


def parse_ufw_log(text: str) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        match = UFW_LINE_RE.search(line)
        if not match:
            continue
        events.append(
            {
                "line_no": line_no,
                "action": match.group("action").upper(),
                "src_ip": match.group("src"),
                "dst_ip": match.group("dst"),
                "proto": match.group("proto").upper(),
                "dst_port": int(match.group("dpt")) if match.group("dpt") else None,
                "raw": line.strip(),
            }
        )
    return events


def parse_suricata_eve(text: str) -> list[dict[str, Any]]:
    alerts: list[dict[str, Any]] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        record = json.loads(stripped)
        if record.get("event_type") != "alert":
            continue
        alert_obj = record.get("alert", {})
        alerts.append(
            {
                "line_no": line_no,
                "src_ip": record.get("src_ip"),
                "dst_ip": record.get("dest_ip"),
                "proto": str(record.get("proto", "")).upper(),
                "sid": alert_obj.get("signature_id"),
                "signature": alert_obj.get("signature", ""),
            }
        )
    return alerts


def verify_policy_against_logs(
    policy: dict[str, Any],
    ufw_text: str,
    eve_text: str,
) -> dict[str, Any]:
    ufw_events = parse_ufw_log(ufw_text)
    eve_alerts = parse_suricata_eve(eve_text)

    rules = policy.get("firewall_rules", [])
    security_violations: list[dict[str, Any]] = []
    availability_regressions: list[dict[str, Any]] = []
    matched_events = 0

    for ev in ufw_events:
        for rule in rules:
            if (
                ev["src_ip"] == rule["src_ip"]
                and ev["dst_ip"] == rule["dst_ip"]
                and ev["proto"] == str(rule["proto"]).upper()
                and ev["dst_port"] == rule.get("dst_port")
            ):
                matched_events += 1
                expected = str(rule["expected_action"]).upper()
                if expected == "BLOCK" and ev["action"] == "ALLOW":
                    security_violations.append(
                        {
                            "rule_id": rule["rule_id"],
                            "line_no": ev["line_no"],
                            "detail": (
                                f"{ev['src_ip']}->{ev['dst_ip']}:{ev['dst_port']}/{ev['proto']} "
                                f"expected BLOCK but observed ALLOW"
                            ),
                        }
                    )
                elif expected == "ALLOW" and ev["action"] == "BLOCK":
                    availability_regressions.append(
                        {
                            "rule_id": rule["rule_id"],
                            "line_no": ev["line_no"],
                            "detail": (
                                f"{ev['src_ip']}->{ev['dst_ip']}:{ev['dst_port']}/{ev['proto']} "
                                f"expected ALLOW but observed BLOCK"
                            ),
                        }
                    )
                break

    ids_expectations = policy.get("ids_expectations", [])
    thresholds = policy.get("thresholds", {})
    min_precision = float(thresholds.get("min_precision", 0.95))
    min_recall = float(thresholds.get("min_recall", 0.95))

    expected_by_sid = {int(item["sid"]): item for item in ids_expectations}
    sig_results: list[dict[str, Any]] = []
    total_tp = 0
    total_fp = 0
    total_fn = 0

    for sid, spec in expected_by_sid.items():
        sid_alerts = [a for a in eve_alerts if a["sid"] == sid]
        matched_tp_alerts = [
            a
            for a in sid_alerts
            if a["src_ip"] == spec["expected_src_ip"]
            and a["dst_ip"] == spec["expected_dst_ip"]
        ]
        unexpected_source_fp = len(sid_alerts) - len(matched_tp_alerts)
        expected_tp = int(spec["expected_true_positives"])
        excess_fp = max(0, len(matched_tp_alerts) - expected_tp)

        observed_tp = min(len(matched_tp_alerts), expected_tp)
        observed_fp = unexpected_source_fp + excess_fp
        missed_fn = max(0, expected_tp - len(matched_tp_alerts))
        max_fp = int(spec.get("max_false_positives", 0))

        sig_passed = (missed_fn == 0) and (observed_fp <= max_fp)
        total_tp += observed_tp
        total_fp += observed_fp
        total_fn += missed_fn

        sig_results.append(
            {
                "sid": sid,
                "name": spec["name"],
                "expected_tp": expected_tp,
                "observed_tp": observed_tp,
                "observed_fp": observed_fp,
                "missed_fn": missed_fn,
                "passed": sig_passed,
            }
        )

    # Any alerts with unknown SIDs are counted as unexpected false positives.
    unknown_sid_alerts = [a for a in eve_alerts if a["sid"] not in expected_by_sid]
    total_fp += len(unknown_sid_alerts)

    precision = total_tp / (total_tp + total_fp) if (total_tp + total_fp) > 0 else 1.0
    recall = total_tp / (total_tp + total_fn) if (total_tp + total_fn) > 0 else 1.0

    fw_passed = (len(security_violations) == 0) and (len(availability_regressions) == 0)
    ids_passed = (
        all(s["passed"] for s in sig_results)
        and len(unknown_sid_alerts) == 0
        and precision >= min_precision
        and recall >= min_recall
    )

    return {
        "policy_version": policy.get("policy_version", "unknown"),
        "environment": policy.get("environment", "unknown"),
        "gate_passed": fw_passed and ids_passed,
        "firewall_summary": {
            "total_events": len(ufw_events),
            "matched_events": matched_events,
            "security_violations": security_violations,
            "availability_regressions": availability_regressions,
            "passed": fw_passed,
        },
        "ids_summary": {
            "total_alerts": len(eve_alerts),
            "total_tp": total_tp,
            "total_fp": total_fp,
            "total_fn": total_fn,
            "unknown_sid_alerts": len(unknown_sid_alerts),
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "min_precision": min_precision,
            "min_recall": min_recall,
            "signatures": sig_results,
            "passed": ids_passed,
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AegisQA Mode B Policy & Log Verifier")
    parser.add_argument("--policy", required=True, type=Path)
    parser.add_argument("--ufw", required=True, type=Path)
    parser.add_argument("--eve", required=True, type=Path)
    parser.add_argument("--out-dir", default=Path("reports"), type=Path)
    args = parser.parse_args(argv)

    policy = yaml.safe_load(args.policy.read_text(encoding="utf-8"))
    ufw_text = args.ufw.read_text(encoding="utf-8")
    eve_text = args.eve.read_text(encoding="utf-8")

    result = verify_policy_against_logs(policy, ufw_text, eve_text)
    json_path, md_path = write_policy_reports(result, args.out_dir)

    print(f"AegisQA Mode B Gate: {'PASS' if result['gate_passed'] else 'FAIL'}")
    print(f"Reports written: {json_path}, {md_path}")
    return 0 if result["gate_passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
