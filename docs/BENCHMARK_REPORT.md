# AegisQA — Verified Quantitative Benchmark Report

- **Measured At**: `2026-12-07 10:25:44 UTC`
- **Runtime Environment**: `Windows 11` / `Python 3.12.10`
- **Reproduce Command**: `python scripts/run_benchmark.py`

> All numbers below are directly measured by executing `scripts/run_benchmark.py` against local embedded `vulnerable` and `patched` targets. No simulated or manually estimated metrics are included.

---

## 1. Mode A — Dual-Brain Discovery & Auto-Crystallization

| Metric | Measured Result | Interpretation |
|---|---:|---|
| Compiled Security & FinTech Invariants | `8` | OWASP API1/2/4/5 + Boundary + Concurrent Idempotency + XSS |
| Confirmed Violations on Vulnerable Build (3/3 Repro) | `8 / 8` | **100.0% Recall** on seeded defects (`100.00%`) |
| False Positives on Patched Build | `0` | **0 False Positives** |
| Auto-Crystallized Zero-LLM `pytest` Tests | `8` | Syntactically verified via `ast.parse()` |
| Discovery + 3x Reproducibility Time (Vulnerable) | `1.446s` | Full 3-run verification across all 8 invariants (connection-pooled) |
| Crystallized `pytest` CI Execution (Patched) | `2.626s` | Standalone subprocess incl. pytest startup; **Exit `0` (100% PASS)** |
| Crystallized `pytest` Recall Check (Vulnerable) | `2.924s` | Standalone subprocess; **Exit `1` (Defects Caught)** |
| Recurring CI LLM Token Cost (After Crystallization) | `$0.00` | Zero runtime LLM calls in CI/CD |

---

## 2. Mode B — Firewall Policy & Suricata IDS Log Verification

| Scenario | Gate Result | FW Violations | TP / FP / FN | Precision / Recall | Execution Time |
|---|---|---:|---|---|---:|
| Clean Baseline (`security_samples/`) | **PASS** | `0` | `6 / 0 / 0` | `1.0000` / `1.0000` | `0.19 ms` |
| Injected Regression (`FW-002` ALLOW + FP/FN) | **FAIL** | `1` | `- / 1 / 1` | Below threshold (`< 0.95`) | `0.12 ms` |

---

## 3. Security-by-Design — SSRF Guard Matrix

| Category | Result |
|---|---|
| Malicious / External / Cloud Metadata URLs Blocked | `5 / 5` (**100% blocked**) |
| Allowlisted Loopback Sandbox URLs Permitted | `2 / 2` (**0% false block**) |

---

## 4. Scope, Limitations & Engineering Honesty

1. **Synthetic Target Scope**: Benchmark numbers reflect verification against `sandbox_target` (6 seeded defect classes / 8 concrete invariants) and synthetic UFW/Suricata logs, not a production enterprise network or commercial security appliance.
2. **Deterministic Offline Benchmark Provider**: The automated benchmark runs `provider="mock"` so CI and offline verification require zero API keys and produce deterministic timings. When `GEMINI_API_KEY` is configured (`provider="gemini"`), LLM latency (~1–3s per call) applies only during initial discovery and triage, never during crystallized CI regression runs.
3. **Active Probing Boundary**: Active HTTP probing is restricted by `engine/ssrf_guard.py` to `AEGIS_ALLOW_HOSTS` (default: loopback only) to prevent unauthorized scanning or SSRF misuse.
