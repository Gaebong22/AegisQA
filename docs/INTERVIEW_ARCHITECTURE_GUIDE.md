# AegisQA — Technical Architecture & Interview Deep-Dive Guide

본 문서는 `AegisQA`의 설계 결정, 트러블슈팅 사례, 보안 설계 원칙을 기술 면접에서 논리적으로 설명하기 위한 공개 기술 가이드입니다.

---

## 1. 핵심 아키텍처 결정 (Why We Built It This Way)

### Q1. 왜 LLM이 테스트를 직접 매번 실행하지 않고 "자동 결정화(Auto-Crystallization)"를 도입했나요?
- **문제**: LLM이 CI/CD 실행마다 테스트를 직접 판단하면 **① 비결정성(Flaky/환각), ② 높은 토큰 비용, ③ 느린 실행 속도** 때문에 배포 머지 게이트로 쓸 수 없습니다.
- **해결**:
  - **Discovery(탐색)**와 **Triage(요약)**에만 Gemini API(구조화 JSON 출력 `response_schema`)를 사용하고,
  - 발견된 결함은 **3회 독립 재실행(`3/3` 재현 검증)**을 통과한 진짜 결함만 순수 Python `pytest` 파일로 자동 컴파일합니다.
  - 결과적으로 CI/CD 회귀 테스트는 **LLM 비용 \$0, 100% 결정론적 실행**이 보장됩니다.

### Q2. LLM의 환각(Hallucination)과 오탐(False Positive)을 어떻게 통제했나요?
4단계 방어선(Defense-in-Depth)을 구현했습니다.
1. **OpenAPI Grounding Guard** (`agent/invariant_compiler.py`): LLM이 OpenAPI 스펙에 존재하지 않는 경로를 지어내면 실행 전에 자동 제거합니다.
2. **3회 독립 재현 검증** (`agent/explorer.py`): 결함이 1회 관측되면 샌드박스를 리셋하고 총 3회 독립 실행해 **3/3 모두 재현된 경우만 `CONFIRMED`**로 승격하고, 일부만 실패하면 `FLAKY_REJECTED`로 격리합니다.
3. **AST 문법 게이트** (`agent/crystallizer.py`): 생성된 `pytest` 코드는 디스크에 저장하기 전 `ast.parse()`로 문법 무결성을 검증합니다.
4. **양방향 CI 검증** (`.github/workflows/qa-gate.yml`): 정상 빌드(`patched`)에서는 100% PASS(오탐 0건), 결함 빌드(`vulnerable`)에서는 100% 결함 검출(Recall 100%)을 동시에 검증해 "형식만 통과하는 가짜 테스트"를 원천 방지합니다.

---

## 2. 개발 중 실제로 잡아낸 2가지 트러블슈팅 사례 (면접 킬러 스토리)

### 사례 1: 핀테크 동시성 테스트에서 발견한 "Lost-Update + 이중 입금(자금 증식)" 버그
- **상황**: 5개의 동일 `Idempotency-Key` 송금 요청을 동시 발사했을 때, 처음에는 송신자(`alice`)의 잔액(`80,000`)만 검사했습니다.
- **발견**: 5개 스레드가 동시에 `100,000`을 읽고 각각 `100,000 - 20,000 = 80,000`을 덮어쓰면서(Lost Update) 송신자 잔액은 우연히 기대값과 일치했지만, 수신자(`bob`) 잔액에는 20,000원이 5번 더해져 **80,000원이 허공에서 증식**하고 서로 다른 `transfer_id` 5개가 발급되는 치명적 버그를 발견했습니다.
- **조치**: `agent/explorer.py`와 `agent/crystallizer.py`에 **고유 `transfer_id` 단일성(`len(transfer_ids) == 1`) + 잔액 불변식**을 함께 검증하도록 보강해 8/8 결함을 100% 검출하도록 개선했습니다.

### 사례 2: Windows 로컬 HTTP 연결 오버헤드 병목 해결 (커넥션 풀링)
- **상황**: Phase 3 Playwright 대시보드 E2E 검증 중 8개 불변식 × 3회 재현 검증이 30초 타임아웃에 근접하는 성능 저하를 관측했습니다.
- **원인**: `mcp_server/aegis_mcp.py`와 자동 결정화 코드가 요청마다 새 `httpx.request()` 연결을 생성해 TCP 핸드셰이크/소켓 정리 비용이 누적되었습니다.
- **조치**: `httpx.Client(limits=httpx.Limits(max_connections=32, max_keepalive_connections=16))` 커넥션 풀링을 적용해 전체 30개 통합 스위트 실행 시간을 **약 45% 단축(158s → 86s)**하고, Mode A 전체 탐색을 **~1.5초대**로 끌어내렸습니다.

---

## 3. 보안 설계 (Security-by-Design) & 비용 통제

- **SSRF / 무단 스캔 방지** (`engine/ssrf_guard.py`): 공개 웹 도구가 임의 외부 사이트나 클라우드 메타데이터(`169.254.169.254`, `metadata.google.internal`)를 공격하지 못하도록 기본 허용 호스트를 루프백(`127.0.0.1`, `localhost`)으로 제한했습니다.
- **Zero-Cost 예산·Rate Limit 가드** (`engine/cost_guard.py`): 일일 LLM 호출 상한(`AEGIS_MAX_DAILY_LLM_CALLS`)과 IP당 실행 Rate Limit을 서버에 강제하고, 키 미설정 또는 한도 도달 시 자동으로 \$0 결정론적 모드로 안전하게 폴백합니다.
- **비루트 컨테이너** (`Dockerfile`): `USER aegis` 비루트 계정으로 실행해 컨테이너 탈출 리스크를 최소화했습니다.

---

## 4. Mode B — 방화벽·Suricata IDS 정책 검증의 실무 확장성

`engine/policy_verifier.py`는 방화벽 정책 명세(YAML)와 실제 관측 로그(UFW, Suricata EVE JSON)를 대조해:
- **Security Violation**: 정책상 `BLOCK`이어야 할 포트가 `ALLOW`로 뚫린 보안 결함
- **Availability Regression**: 정책상 `ALLOW`여야 할 정상 트래픽이 `BLOCK`된 가용성 장애
- **IDS 탐지 품질**: 시그니처(SID)별 `TP / FP / FN`, `Precision`, `Recall`을 계산하고 임계치(`>= 0.95`) 미달 시 CI 게이트를 자동 `FAIL` 처리합니다.
