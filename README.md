# AegisQA — Auto-Crystallizing Agentic QA & Security Regression Platform

![Python](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-Control%20Plane-009688?logo=fastapi&logoColor=white)
![Playwright](https://img.shields.io/badge/Playwright-Web%20E2E-2EAD33?logo=playwright&logoColor=white)
![MCP](https://img.shields.io/badge/MCP-2.x%20Tool%20Server-6366F1)
![Gemini](https://img.shields.io/badge/Gemini%20API-google--genai-4285F4?logo=google&logoColor=white)
![Tests](https://img.shields.io/badge/Tests-30%20Passed-22C55E)

> **AI 에이전트가 탐색·변이 공격으로 결함과 보안 취약점을 발견하면, 3회 독립 재현 검증을 통과한 진짜 결함만 LLM 비용 \$0의 결정론적 `pytest` 회귀 코드로 자동 결정화(Auto-Crystallization)해 CI/CD 품질 게이트로 고정하는 QA · 보안 검증 플랫폼**

---

## 핵심 문제 해결 (Why AegisQA)

기존 LLM 기반 테스트 도구는 매 실행마다 AI가 판단하기 때문에 **비결정성(Flaky/환각), 높은 토큰 비용, 느린 속도**로 인해 실제 CI/CD 머지 게이트에 적용하기 어렵습니다.

`AegisQA`는 이를 **Dual-Brain 아키텍처**로 분리해 해결합니다.
1. **탐색 · 트리아지(AI)**: OpenAPI 스펙에서 불변식(Invariant)을 추출하고(OpenAPI Grounding Guard로 환각 경로 차단) 증거 기반 리포트를 요약합니다.
2. **검증 · 회귀(결정론적 코드)**: `3/3` 재현이 입증된 결함만 순수 Python `pytest` 코드로 컴파일(`ast.parse` 문법 검증)하여, 이후 CI/CD 반복 실행 시 **LLM 비용 \$0 · 100% 재현성**을 보장합니다.

```mermaid
flowchart LR
    A["OpenAPI Spec / Policy YAML"] --> B["Spec-to-Invariant Compiler (Gemini API + Grounding Guard)"]
    B --> C["MCP 2.x Tool Server + Red-Team Explorer (SSRF-Guarded)"]
    C -->|"Candidate Violation"| D["3x Reproducibility Verifier"]
    D -->|"3/3 Confirmed"| E["Auto-Crystallizer (Zero-LLM pytest + AST Gate)"]
    E --> F["GitHub Actions Bidirectional CI Gate"]
    C --> G["Mode B: UFW & Suricata EVE Policy Verifier"]
    F --> H["AegisQA Studio Web Dashboard (SSE + Cost Guard)"]
```

---

## 주요 기능 (2-Mode Architecture)

| 모드 | 대상 영역 | 핵심 검증 항목 |
|---|---|---|
| **Mode A** (`agent/`, `sandbox_target/`) | Web / API / FinTech QA & SDET | OWASP API1(IDOR), API2(JWT `alg:none`/서명), API4(Rate Limit), API5(BFLA), 결제 경계값(≤0), 5스레드 동시성 멱등성(Lost-Update/이중입금), XSS/SQLi 입력 검증, Playwright Web E2E |
| **Mode B** (`engine/policy_verifier.py`) | 방화벽 · IDS 보안 솔루션 QA | 방화벽 정책(YAML) ↔ UFW 로그 ALLOW/BLOCK 정합성(보안 위반/가용성 회귀), Suricata EVE JSON 시그니처별 `TP/FP/FN/Precision/Recall` 산출 및 CI 게이트 판정 |
| **Studio UI** (`web_app/`) | 1-Click 라이브 데모 & 제어판 | 실시간 SSE 탐색 스트리밍, 웹에서 원클릭 양방향 `pytest` 검증(취약 빌드 검출 + 패치 빌드 100% PASS), `.py` / GitHub Actions YAML / 리포트 `.md` 다운로드, SSRF 테스터, Zero-Cost 예산 가드 |

---

## 실측 벤치마크 요약

`python scripts/run_benchmark.py` 실행 기준(Windows 11 / Python 3.12.10) 실측 결과입니다. 자세한 방법론과 한계는 [BENCHMARK_REPORT.md](docs/BENCHMARK_REPORT.md)에 기록되어 있습니다.

| 검증 지표 | 실측 결과 | 비고 |
|---|---|---|
| Mode A 결함 검출률 (`vulnerable`) | **8 / 8 (100.0% Recall)** | 3/3 독립 재현 검증 통과 결함만 확정 |
| Mode A 오탐 (`patched`) | **0 False Positives** | 정상 빌드에서 오탐 0건 |
| 자동 결정화 `pytest` CI 실행 | **2.63s** (`$0.00` LLM 비용) | 커넥션 풀링 적용으로 12.03s → 2.63s (4.6x 개선) |
| Mode B 방화벽·Suricata 정책 검증 | **0.19ms PASS / 0.12ms 회귀 탐지** | `Precision 1.0`, `Recall 1.0`, `FW-002` 위반·FP/FN 즉시 차단 |
| SSRF Guard 차단 매트릭스 | **5 / 5 차단 (100%)** | `169.254.169.254`, `metadata.google.internal`, 외부 호스트 차단 |
| 전체 통합 테스트 스위트 | **30 / 30 PASS (32.89s)** | API · 보안 · Mode B · MCP/Agent · Web · Playwright Chromium E2E |

---

## 프로젝트 구조

```text
AegisQA/
├── sandbox_target/          # 토글형 결함/보안 샌드박스 앱 (FastAPI + Web UI)
├── engine/                  # Mode B 정책 검증기, SSRF 가드, Zero-Cost 가드, 리포터
├── mcp_server/              # MCP 2.x 표준 보안·QA 도구 서버 (5개 도구)
├── agent/                   # Gemini API 컴파일러, Red-Team 탐색기, Auto-Crystallizer, 트리아지 CLI
├── web_app/                 # AegisQA Studio 상용형 웹 대시보드 (FastAPI + SSE UI)
├── security_samples/        # Mode B용 100% 합성 방화벽 정책 YAML & UFW/Suricata 로그
├── scripts/                 # 재현 가능한 정량 벤치마크 하네스 (run_benchmark.py)
├── tests/                   # API, Security/Mode B, Agent, Web, Playwright E2E (총 30개)
├── docs/                    # MVP 설계서, 벤치마크 리포트, 기술 아키텍처 면접 가이드
├── Dockerfile               # 비루트(non-root) 컨테이너 이미지
├── docker-compose.yml       # Studio + Sandbox + QA Runner 원커맨드 실행
└── .github/workflows/       # 양방향 CI 품질 게이트 (qa-gate.yml)
```

---

## 빠른 시작 (Quickstart)

### 1. AegisQA Studio 웹 대시보드 실행 (기본 비용 \$0)
```bash
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
# Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
playwright install chromium

uvicorn web_app.server:app --host 127.0.0.1 --port 8080
```
브라우저에서 `http://127.0.0.1:8080`에 접속하면 내장 샌드박스(`vulnerable`/`patched`)로 즉시 1-Click 데모를 실행할 수 있습니다.

### 2. Google AI Studio 무료 Gemini API 연결 (선택)
`.env` 파일을 만들고 무료 API 키를 입력하면 자동으로 `gemini-3.5-flash-lite`가 연결됩니다([.env.example](.env.example) 참고). 키가 없거나 일일 예산 상한(`AEGIS_MAX_DAILY_LLM_CALLS`)에 도달하면 자동으로 \$0 결정론적 모드로 안전하게 동작합니다.
```env
GEMINI_API_KEY=your-free-google-ai-studio-key
GEMINI_MODEL=gemini-3.5-flash-lite
AEGIS_MAX_DAILY_LLM_CALLS=20
```

### 3. 테스트 · 벤치마크 · Docker 실행
```bash
# 전체 30개 통합 테스트 실행
pytest tests/api tests/security tests/agent tests/web tests/e2e -v

# 정량 벤치마크 재측정
python scripts/run_benchmark.py

# Mode B 방화벽·Suricata CLI 단독 실행
python -m engine.policy_verifier \
  --policy security_samples/firewall_policy.yaml \
  --ufw security_samples/sample_ufw.log \
  --eve security_samples/sample_suricata_eve.jsonl

# Docker 실행
docker compose up --build aegisqa-studio
```

---

## Security-by-Design
- **SSRF / 무단 스캔 차단**: `engine/ssrf_guard.py`가 기본 허용 호스트를 루프백(`127.0.0.1`, `localhost`)으로 제한하며 클라우드 메타데이터(`169.254.169.254`) 및 외부 사이트 능동 프로빙을 차단합니다.
- **비용 폭탄 방지**: `engine/cost_guard.py`가 일일 LLM 호출 상한 및 IP별 Rate Limit을 서버 레벨에서 강제합니다.
- **합성 데이터 원칙**: 본 저장소는 100% 합성·공개 테스트 데이터만 포함합니다.

---

## 문서 안내
- [MVP 설계 및 아키텍처 문서](docs/MVP_DESIGN_AND_ARCHITECTURE.md)
- [정량 벤치마크 리포트](docs/BENCHMARK_REPORT.md)
- [기술 아키텍처 & 트러블슈팅 심화 가이드](docs/INTERVIEW_ARCHITECTURE_GUIDE.md)
