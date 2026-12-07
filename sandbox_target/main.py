"""FastAPI Sandbox Target Application (FinTech Wallet + Auth + Admin Audit).

Supports `AEGIS_BUG_MODE` environment variable:
- `patched` (default): All 6 seeded defects are fixed. Baseline tests pass 100%.
- `vulnerable`: Activates 6 realistic OWASP & FinTech defects to prove test recall.
"""

from __future__ import annotations

import os
import re
import time
from pathlib import Path
from typing import Annotated

from fastapi import Depends, FastAPI, Header, HTTPException, Request, status
from fastapi.responses import HTMLResponse

from sandbox_target.auth import create_access_token, decode_access_token, verify_password
from sandbox_target.models import (
    AuditLogEntry,
    LoginRequest,
    OrderResponse,
    SandboxStore,
    TokenResponse,
    TransferRequest,
    TransferResponse,
    UserProfileResponse,
    WalletResponse,
)

STATIC_INDEX = Path(__file__).parent / "static" / "index.html"
RATE_LIMIT_WINDOW_SECONDS = 60.0
RATE_LIMIT_MAX_FAILURES = 5

DANGEROUS_MEMO_PATTERNS = re.compile(
    r"(<script\b|</script>|javascript:|onerror\s*=|onload\s*=|\bunion\s+select\b|\bdrop\s+table\b|--|;\s*delete\b)",
    re.IGNORECASE,
)


def create_app(bug_mode: str | None = None) -> FastAPI:
    resolved_mode = (bug_mode or os.getenv("AEGIS_BUG_MODE", "patched")).strip().lower()
    if resolved_mode not in {"patched", "vulnerable"}:
        raise ValueError(f"Unsupported AEGIS_BUG_MODE: {resolved_mode}")

    app = FastAPI(
        title="AegisQA Sandbox Target (Mini FinTech & Auth)",
        version="1.0.0",
        description=(
            "Deterministic sandbox service with toggleable defects "
            "(IDOR, BFLA, JWT bypass, payment idempotency/race, negative transfer, missing rate limit)."
        ),
    )
    store = SandboxStore()
    app.state.bug_mode = resolved_mode
    app.state.store = store

    def get_current_user(
        authorization: Annotated[str | None, Header()] = None,
    ) -> dict:
        if not authorization or not authorization.lower().startswith("bearer "):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing Bearer token",
            )
        raw_token = authorization.split(" ", 1)[1].strip()
        try:
            payload = decode_access_token(raw_token, bug_mode=app.state.bug_mode)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=str(exc),
            ) from exc

        user_id = payload.get("user_id")
        if user_id not in store.users_by_id:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Unknown user",
            )
        return payload

    @app.get("/", response_class=HTMLResponse, include_in_schema=False)
    def serve_ui() -> HTMLResponse:
        return HTMLResponse(STATIC_INDEX.read_text(encoding="utf-8"))

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "bug_mode": app.state.bug_mode}

    @app.post("/api/sandbox/reset")
    def reset_sandbox() -> dict[str, str]:
        store.reset()
        return {"status": "reset", "bug_mode": app.state.bug_mode}

    @app.post("/api/auth/login", response_model=TokenResponse)
    def login(body: LoginRequest, request: Request) -> TokenResponse:
        client_host = request.client.host if request.client else "unknown"
        rate_key = f"{body.username}:{client_host}"
        now = time.time()

        # DEFECT-06 (OWASP API4:2023): Missing rate limiting in vulnerable mode.
        if app.state.bug_mode == "patched":
            with store.lock:
                recent = [
                    ts
                    for ts in store.login_failures.get(rate_key, [])
                    if now - ts <= RATE_LIMIT_WINDOW_SECONDS
                ]
                store.login_failures[rate_key] = recent
                if len(recent) >= RATE_LIMIT_MAX_FAILURES:
                    raise HTTPException(
                        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                        detail="Too many failed login attempts. Try again later.",
                    )

        user = store.users_by_name.get(body.username)
        if not user or not verify_password(body.password, user.password_hash):
            if app.state.bug_mode == "patched":
                with store.lock:
                    store.login_failures.setdefault(rate_key, []).append(now)
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid username or password",
            )

        if app.state.bug_mode == "patched":
            with store.lock:
                store.login_failures.pop(rate_key, None)

        token = create_access_token(
            user_id=user.user_id,
            username=user.username,
            role=user.role,
        )
        with store.lock:
            store.record_audit(user.username, "LOGIN", f"Successful login from {client_host}")
        return TokenResponse(
            access_token=token,
            user_id=user.user_id,
            username=user.username,
            role=user.role,
        )

    @app.get("/api/me", response_model=UserProfileResponse)
    def get_me(current_user: dict = Depends(get_current_user)) -> UserProfileResponse:
        user = store.users_by_id[current_user["user_id"]]
        return UserProfileResponse(
            user_id=user.user_id,
            username=user.username,
            role=user.role,
            balance=user.balance,
        )

    @app.get("/api/wallets/{user_id}", response_model=WalletResponse)
    def get_wallet(
        user_id: int,
        current_user: dict = Depends(get_current_user),
    ) -> WalletResponse:
        # DEFECT-01 (OWASP API1:2023 IDOR): Missing ownership check in vulnerable mode.
        if app.state.bug_mode == "patched":
            if current_user["user_id"] != user_id and current_user.get("role") != "admin":
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Access denied to another user's wallet",
                )

        target = store.users_by_id.get(user_id)
        if not target:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Wallet not found")
        return WalletResponse(
            user_id=target.user_id,
            username=target.username,
            balance=target.balance,
        )

    @app.get("/api/orders/{order_id}", response_model=OrderResponse)
    def get_order(
        order_id: int,
        current_user: dict = Depends(get_current_user),
    ) -> OrderResponse:
        order = store.orders.get(order_id)
        if not order:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Order not found")

        # DEFECT-01 (OWASP API1:2023 IDOR): Missing ownership check in vulnerable mode.
        if app.state.bug_mode == "patched":
            if order["user_id"] != current_user["user_id"] and current_user.get("role") != "admin":
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Access denied to another user's order",
                )

        return OrderResponse(**order)

    @app.post("/api/transfers", response_model=TransferResponse)
    def create_transfer(
        body: TransferRequest,
        current_user: dict = Depends(get_current_user),
        idempotency_key: Annotated[str | None, Header(alias="Idempotency-Key")] = None,
    ) -> TransferResponse:
        sender_id = current_user["user_id"]
        if body.to_user_id not in store.users_by_id:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Recipient not found")

        if app.state.bug_mode == "patched":
            if body.to_user_id == sender_id:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Self-transfer is not allowed",
                )
            # DEFECT-05 fix: Strict positive amount validation.
            if body.amount <= 0:
                raise HTTPException(
                    status_code=422,
                    detail="Transfer amount must be greater than zero",
                )
            if body.memo and DANGEROUS_MEMO_PATTERNS.search(body.memo):
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Transfer memo contains disallowed characters or patterns",
                )

            # DEFECT-04 fix: Atomic lock + idempotency key deduplication.
            with store.lock:
                if idempotency_key:
                    cache_key = (sender_id, idempotency_key)
                    cached = store.idempotency_cache.get(cache_key)
                    if cached is not None:
                        return TransferResponse(**{**cached, "replayed": True})

                sender = store.users_by_id[sender_id]
                recipient = store.users_by_id[body.to_user_id]
                if sender.balance < body.amount:
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail="Insufficient balance",
                    )

                sender.balance -= body.amount
                recipient.balance += body.amount
                store.transfer_seq += 1
                result = {
                    "transfer_id": f"TX-{store.transfer_seq}",
                    "from_user_id": sender.user_id,
                    "to_user_id": recipient.user_id,
                    "amount": body.amount,
                    "from_balance_after": sender.balance,
                    "to_balance_after": recipient.balance,
                    "idempotency_key": idempotency_key,
                    "replayed": False,
                }
                if idempotency_key:
                    store.idempotency_cache[(sender_id, idempotency_key)] = result
                store.record_audit(
                    sender.username,
                    "TRANSFER",
                    f"{sender.username} -> {recipient.username} ({body.amount} KRW)",
                )
                return TransferResponse(**result)

        # Vulnerable mode:
        # DEFECT-05: Allows amount <= 0.
        # DEFECT-04: Ignores Idempotency-Key and performs unlocked read-modify-write.
        sender = store.users_by_id[sender_id]
        recipient = store.users_by_id[body.to_user_id]
        sender_bal = sender.balance
        if sender_bal < body.amount:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Insufficient balance",
            )
        time.sleep(0.05)  # Simulates DB I/O latency exposing concurrent race condition
        sender.balance = sender_bal - body.amount
        recipient.balance += body.amount
        store.transfer_seq += 1
        return TransferResponse(
            transfer_id=f"TX-{store.transfer_seq}",
            from_user_id=sender.user_id,
            to_user_id=recipient.user_id,
            amount=body.amount,
            from_balance_after=sender.balance,
            to_balance_after=recipient.balance,
            idempotency_key=idempotency_key,
            replayed=False,
        )

    @app.get("/api/admin/audit-logs", response_model=list[AuditLogEntry])
    def list_audit_logs(current_user: dict = Depends(get_current_user)) -> list[AuditLogEntry]:
        # DEFECT-02 (OWASP API5:2023 BFLA): Missing admin role check in vulnerable mode.
        if app.state.bug_mode == "patched":
            if current_user.get("role") != "admin":
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Admin privileges required",
                )
        return [AuditLogEntry(**entry) for entry in store.audit_logs]

    return app


app = create_app()
