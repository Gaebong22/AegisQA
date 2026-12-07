# AegisQA — MVP 상세 기획서 및 시스템 아키텍처

- 작성일: 2026-12-07
- 프로젝트 성격: **상용 배포형(Live Demo + Self-Hosted) AI 보조 QA · 보안 회귀 검증 플랫폼**
- 핵심 타깃 직무:
  1. **1순위 — 중견·대기업 보안 제품 QA** (안랩, 윈스, 펜타시큐리티, 시큐아이, 지니언스, SK쉴더스, 클라우드/웹보안 SaaS 등)
  2. **2순위 — 고연봉 금융·핀테크·플랫폼 SQA / SDET** (토스, 카카오뱅크, 카카오페이, 네이버·네이버파이낸셜, 쿠팡·쿠팡페이, 당근 등)

---

## 1. 해결하려는 문제와 핵심 차별화

### 기존 AI QA 도구의 3가지 한계
1. **비결정성(Flakiness)과 환각**: LLM이 매번 테스트를 직접 실행하면 같은 코드에서도 결과가 흔들려 CI/CD 머지 게이트로 쓰기 어렵다.
2. **높은 실행 비용과 느린 속도**: 모든 회귀 실행마다 토큰 비용과 지연 시간이 누적된다.
3. **기능 Happy-Path 편중**: 단순 UI 클릭 생성에 그쳐, 실제 장애와 사고를 일으키는 **보안 취약점(IDOR·BFLA·JWT·Rate Limit), 금융 정합성(멱등성·동시성), 보안 정책 오탐/미탐**을 놓친다.

### AegisQA의 해법: Dual-Brain + Auto-Crystallization
```mermaid
flowchart LR
    A["Spec / OpenAPI / Policy YAML"] --> B["Spec-to-Invariant Compiler (LLM)"]
    B --> C["MCP Exploratory & Red-Team Agent"]
    C -->|"Confirmed Finding"| D["3x Reproducibility Verifier"]
    D -->|"Zero-Flake Pass"| E["Auto-Crystallizer (pytest / Playwright Code)"]
    E --> F["GitHub Actions / Docker CI Gate"]
    F -->|"Failure Evidence"| G["Evidence-Grounded AI Triage & Report"]
```

1. **Spec-to-Invariant Compiler**: 단순 테스트케이스 목록이 아니라 **절대 깨지면 안 되는 불변식(Invariant)**을 추출해 적대적 변이(Adversarial Mutation) 입력을 생성한다.
2. **Auto-Crystallization(자동 결정화)**: AI 에이전트가 발견한 결함 중 **3회 반복 실행으로 재현이 입증된 진짜 결함만** 순수 Python(`pytest` / `Playwright`) 코드로 컴파일해 영구 회귀 테스트로 굳힌다. 이후 CI 실행은 **LLM 비용 0원, 100% 결정론적**으로 동작한다.
3. **코어 1개 + 범용 데모 2모드**:
   - **Mode A (Web / API / FinTech QA)**: 인증·인가, 결제 정합성, 입력 검증, Rate Limit, Web E2E
   - **Mode B (Security Policy & Log QA)**: 방화벽/IDS 정책 명세(YAML) ↔ Suricata EVE JSON / UFW 로그 정합성 및 TP/FP/FN 회귀 검증

---

## 2. Phase 1 샌드박스 타깃 설계 (`sandbox_target`)

테스트 스위트가 "진짜 결함을 잡는 테스트인지"를 객관적으로 입증하기 위해, 환경변수 `AEGIS_BUG_MODE` 하나로 **취약 모드(`vulnerable`)**와 **패치 모드(`patched`)**를 전환하는 미니 핀테크·인증 웹/API 앱을 직접 구축한다.

### 의도된 결함 카탈로그 (6종 — 모두 합성·공개 시나리오)

| ID | 분류 | 엔드포인트 | 결함 내용 (`vulnerable` 모드) | 정상 기대 동작 (`patched` 모드) |
|---|---|---|---|---|
| **DEFECT-01** | OWASP API1:2023 (IDOR) | `GET /api/wallets/{user_id}`, `GET /api/orders/{order_id}` | 요청자 소유권 검증 누락으로 타인 잔액·주문 조회 가능 | 본인 또는 `admin`만 조회 허용, 타인 접근 시 `403 Forbidden` |
| **DEFECT-02** | OWASP API5:2023 (BFLA) | `GET /api/admin/audit-logs` | 일반 `user` 토큰으로도 관리자 감사 로그 조회 허용 | `role == "admin"` 검증, 일반 사용자 시 `403 Forbidden` |
| **DEFECT-03** | OWASP API2:2023 (Broken Auth) | JWT 검증 미들웨어 | `alg: none` 또는 서명이 변조된 토큰을 검증 없이 수용 | HMAC-SHA256 서명·알고리즘·만료시간 엄격 검증, 실패 시 `401` |
| **DEFECT-04** | FinTech 정합성 (멱등성/동시성) | `POST /api/transfers` | `Idempotency-Key` 미적용 및 잔액 갱신 락 부재로 중복·동시 요청 시 이중 출금 | 동일 `Idempotency-Key`는 최초 응답 재반환 + 트랜잭션 락으로 단일 출금 보장 |
| **DEFECT-05** | 경계값·비즈니스 로직 | `POST /api/transfers` | 음수/0원 송금 허용(`amount <= 0`)으로 상대방 잔액을 탈취 가능 | `amount > 0` 및 잔액 충분 여부 검증, 위반 시 `422` / `400` |
| **DEFECT-06** | OWASP API4:2023 (Rate Limit) | `POST /api/auth/login` | 로그인 연속 실패 제한 부재(무차별 대입 가능) | 동일 계정/IP 기준 짧은 시간 내 5회 초과 실패 시 `429 Too Many Requests` |

### 양방향 QA 게이트 검증 기준
- **정상 빌드 (`AEGIS_BUG_MODE=patched`)**: 전체 테스트 **100% PASS (오탐 FP = 0)**
- **결함 빌드 (`AEGIS_BUG_MODE=vulnerable`)**: 6종 결함 전용 테스트가 **6/6 전부 결함 탐지(Recall = 100%)**

---

## 3. Mode B: 보안 정책·로그 검증 엔진 설계 (`engine/policy_verifier.py`)

기존 개인 보안 실습(OPNsense, Suricata IDS, Ubuntu UFW, Network Gateway)을 자동화 QA 엔지니어링으로 승화시키는 핵심 모듈이다.

### 입력
1. **정책 명세 (`firewall_policy.yaml`)**: 허용/차단 규칙(예: `Client 10.10.10.10 -> Server 10.20.20.10:22 ALLOW`, `:8080 BLOCK`)과 기대 IDS 시그니처(`sid:1000001` 등)
2. **UFW/방화벽 로그 (`sample_ufw.log`)**: 실제 패킷 허용/차단 관측 로그
3. **Suricata EVE JSON (`sample_suricata_eve.jsonl`)**: IDS 탐지 이벤트 로그 + 검증용 Ground Truth 라벨(시나리오별 기대 탐지 여부)

### 출력 및 판정 지표
- **방화벽 정책 정합성**: 정책상 `BLOCK` 대상 트래픽이 허용되었거나(`Policy Violation`), `ALLOW` 대상이 차단된 사례 자동 검출
- **IDS 탐지 품질 지표**: `True Positive (TP)`, `False Positive (FP)`, `False Negative (FN)`, `Precision`, `Recall` 자동 계산 및 임계치 미달 시 CI 게이트 `FAIL`
- **산출물**: `reports/policy_report.json` 및 `reports/policy_report.md`

---

## 4. 보안 설계 원칙 (Security-by-Design)

상용 서비스 형태로 공개 배포할 때 발생할 수 있는 보안 리스크를 설계 단계부터 차단한다.

1. **SSRF 및 무단 스캔 원천 차단**:
   - 공개 호스팅 데모에서는 사용자가 임의 외부 IP/도메인에 공격 패킷을 보내는 기능을 비활성화한다.
   - 허용 모드: ① 내장 샌드박스 타깃(`127.0.0.1` allowlist) 1-Click 데모, ② 업로드된 OpenAPI 스펙/로그 정적·오프라인 분석
   - 실제 사내/개인 서비스 대상 능동 검증은 **Self-Hosted Docker(`docker compose up`)** 환경에서만 동작하도록 강제한다.
2. **실행 격리**: 자동 결정화된 테스트 코드는 비루트(non-root) Docker 컨테이너와 실행 타임아웃·네트워크 제한 하에 실행한다.
3. **기밀 분리**: 사내 자료·실제 계정·실제 서버 IP는 일절 포함하지 않고 100% 합성 데이터만 사용한다.

---

## 5. 단계별 전체 개발 로드맵 (Phase 1 ~ 4)

| 단계 | 기간(목표) | 핵심 산출물 | 완료 기준 (DoD) |
|---|---|---|---|
| **Phase 1 (현재)** | 1~3주차 | `sandbox_target`(Web+API, 결함 6종 토글) + `engine/policy_verifier` + `pytest`/`Playwright` 기준 스위트 + Docker + GitHub Actions 양방향 CI 게이트 | `patched` 100% PASS, `vulnerable` 6/6 결함 탐지, Mode B TP/FP/FN 리포트 자동 생성 |
| **Phase 2** | 4~7주차 | MCP 도구 서버(HTTP/Playwright/Log) + LangGraph 기반 Spec-to-Invariant & Red-Team 탐색 에이전트 + **Auto-Crystallizer**(3회 재현 검증 → `pytest` 코드 자동 생성) | AI가 샌드박스 타깃에서 결함을 자율 발견하고 실행 가능한 `pytest` 파일로 자동 저장·통과 |
| **Phase 3** | 8~10주차 | `FastAPI` 백엔드 + `Next.js` 대시보드(실시간 SSE 에이전트 로그, 코드 다운로드, CI YAML 내보내기) + 공개 URL 배포 + Self-Host Docker 패키지 | 외부 면접관이 URL에서 1-Click 데모 체험 및 리포트/코드 확인 가능 |
| **Phase 4** | 11~12주차 | 플랫폼 자체 테스트 커버리지 + AI 생성 유효율/오탐률/시간 절감 벤치마크 문서 + **보안 QA용 / 금융·플랫폼 SDET용** 포트폴리오 분기 | 공개 GitHub README + 라이브 데모 + 정량 벤치마크표 완성 |

---

## 6. 지원 기업별 포트폴리오 강조 매핑

- **보안 중견·대기업 (안랩·윈스·펜타시큐리티·시큐아이·지니언스·SK쉴더스)**
  - 전면 배치: **Mode B(방화벽/Suricata 정책·오탐·미탐 회귀)** + **OWASP API 보안 결함 검출(IDOR/BFLA/JWT/Rate Limit)** + **SSRF 차단 Security-by-Design** + 기존 OPNsense·Suricata·Ubuntu 실습
- **고연봉 금융·핀테크·플랫폼 (토스·카카오뱅크·네이버·쿠팡·당근)**
  - 전면 배치: **결제 멱등성·동시성·경계값 불변식 검증** + **AI 탐색 → 결정론적 `pytest`/`Playwright` 자동 결정화** + **GitHub Actions 양방향 CI 품질 게이트** + 기존 멀티플랫폼 릴리스 QA 경력
