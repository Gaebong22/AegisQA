"""Pydantic schemas and resettable in-memory datastore for the sandbox target."""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Any

from pydantic import BaseModel, Field

from sandbox_target.auth import hash_password


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=64)
    password: str = Field(..., min_length=1, max_length=128)


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user_id: int
    username: str
    role: str


class UserProfileResponse(BaseModel):
    user_id: int
    username: str
    role: str
    balance: int


class WalletResponse(BaseModel):
    user_id: int
    username: str
    balance: int
    currency: str = "KRW"


class OrderResponse(BaseModel):
    order_id: int
    user_id: int
    item_name: str
    amount: int
    status: str


class TransferRequest(BaseModel):
    to_user_id: int
    amount: int
    memo: str = Field(default="", max_length=200)


class TransferResponse(BaseModel):
    transfer_id: str
    from_user_id: int
    to_user_id: int
    amount: int
    from_balance_after: int
    to_balance_after: int
    idempotency_key: str | None = None
    replayed: bool = False


class AuditLogEntry(BaseModel):
    log_id: int
    timestamp: float
    actor: str
    action: str
    detail: str


@dataclass
class UserRecord:
    user_id: int
    username: str
    role: str
    password_hash: str
    balance: int


@dataclass
class SandboxStore:
    """Thread-safe, resettable in-memory store for deterministic QA verification."""

    lock: threading.Lock = field(default_factory=threading.Lock)
    users_by_id: dict[int, UserRecord] = field(default_factory=dict)
    users_by_name: dict[str, UserRecord] = field(default_factory=dict)
    orders: dict[int, dict[str, Any]] = field(default_factory=dict)
    audit_logs: list[dict[str, Any]] = field(default_factory=list)
    idempotency_cache: dict[tuple[int, str], dict[str, Any]] = field(default_factory=dict)
    login_failures: dict[str, list[float]] = field(default_factory=dict)
    transfer_seq: int = 1000

    def __post_init__(self) -> None:
        self.reset()

    def reset(self) -> None:
        with self.lock:
            alice = UserRecord(
                user_id=1,
                username="alice",
                role="user",
                password_hash=hash_password("AlicePass123!"),
                balance=100_000,
            )
            bob = UserRecord(
                user_id=2,
                username="bob",
                role="user",
                password_hash=hash_password("BobPass123!"),
                balance=50_000,
            )
            admin = UserRecord(
                user_id=99,
                username="admin",
                role="admin",
                password_hash=hash_password("AdminPass123!"),
                balance=500_000,
            )
            self.users_by_id = {u.user_id: u for u in (alice, bob, admin)}
            self.users_by_name = {u.username: u for u in (alice, bob, admin)}
            self.orders = {
                101: {
                    "order_id": 101,
                    "user_id": 1,
                    "item_name": "Cloud WAF Pro Subscription",
                    "amount": 25_000,
                    "status": "PAID",
                },
                102: {
                    "order_id": 102,
                    "user_id": 2,
                    "item_name": "FIDO2 Hardware Security Key",
                    "amount": 15_000,
                    "status": "PAID",
                },
            }
            now = time.time()
            self.audit_logs = [
                {
                    "log_id": 1,
                    "timestamp": now - 300,
                    "actor": "admin",
                    "action": "POLICY_SYNC",
                    "detail": "Synced baseline firewall policy v1.0",
                },
                {
                    "log_id": 2,
                    "timestamp": now - 120,
                    "actor": "system",
                    "action": "KEY_ROTATION",
                    "detail": "Verified signing key integrity",
                },
            ]
            self.idempotency_cache = {}
            self.login_failures = {}
            self.transfer_seq = 1000

    def record_audit(self, actor: str, action: str, detail: str) -> None:
        self.audit_logs.append(
            {
                "log_id": len(self.audit_logs) + 1,
                "timestamp": time.time(),
                "actor": actor,
                "action": action,
                "detail": detail,
            }
        )
