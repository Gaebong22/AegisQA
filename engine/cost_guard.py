"""Zero-Cost Budget & Rate-Limit Guard for AegisQA Web Platform.

Protects public demos and personal deployments from unexpected LLM bills by:
1. Enforcing a strict daily LLM call cap (`AEGIS_MAX_DAILY_LLM_CALLS`, default 20).
2. Enforcing a per-IP sliding window run limit (`AEGIS_IP_RUN_LIMIT`, default 10 / 10min).
3. Falling back gracefully to deterministic $0 mode or blocking paid overrun.
"""

from __future__ import annotations

import datetime
import os
import threading
import time
from dataclasses import dataclass, field


class CostGuardError(RuntimeError):
    """Raised when a request exceeds the configured zero-cost safety budget or IP rate limit."""


@dataclass
class CostGuard:
    max_daily_llm_calls: int = field(
        default_factory=lambda: int(os.getenv("AEGIS_MAX_DAILY_LLM_CALLS", "20"))
    )
    max_runs_per_ip_window: int = field(
        default_factory=lambda: int(os.getenv("AEGIS_IP_RUN_LIMIT", "15"))
    )
    window_seconds: float = 600.0
    _lock: threading.Lock = field(default_factory=threading.Lock)
    _day_key: str = field(default_factory=lambda: datetime.date.today().isoformat())
    _daily_llm_calls: int = 0
    _ip_runs: dict[str, list[float]] = field(default_factory=dict)

    def _rollover_if_new_day(self) -> None:
        today = datetime.date.today().isoformat()
        if today != self._day_key:
            self._day_key = today
            self._daily_llm_calls = 0

    def check_ip_rate_limit(self, client_ip: str) -> None:
        now = time.time()
        with self._lock:
            recent = [
                ts for ts in self._ip_runs.get(client_ip, []) if now - ts <= self.window_seconds
            ]
            if len(recent) >= self.max_runs_per_ip_window:
                raise CostGuardError(
                    f"Rate limit reached ({self.max_runs_per_ip_window} runs per "
                    f"{int(self.window_seconds // 60)} min). Try again shortly."
                )
            recent.append(now)
            self._ip_runs[client_ip] = recent

    def try_reserve_llm_calls(self, count: int = 2) -> bool:
        """Reserve `count` Gemini API calls if within the daily budget. Returns True if allowed."""
        with self._lock:
            self._rollover_if_new_day()
            if self._daily_llm_calls + count > self.max_daily_llm_calls:
                return False
            self._daily_llm_calls += count
            return True

    def status(self) -> dict:
        with self._lock:
            self._rollover_if_new_day()
            remaining = max(0, self.max_daily_llm_calls - self._daily_llm_calls)
            return {
                "date": self._day_key,
                "max_daily_llm_calls": self.max_daily_llm_calls,
                "used_daily_llm_calls": self._daily_llm_calls,
                "remaining_daily_llm_calls": remaining,
                "max_runs_per_ip_window": self.max_runs_per_ip_window,
                "window_seconds": int(self.window_seconds),
            }
