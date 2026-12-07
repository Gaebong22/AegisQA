"""Lightweight HMAC-SHA256 JWT and password helpers for the sandbox target.

Intentional DEFECT-03 (OWASP API2:2023 Broken Authentication):
When `bug_mode == "vulnerable"`, `decode_access_token` accepts unsigned
`alg: none` tokens and skips HMAC signature verification.
When `bug_mode == "patched"`, algorithm, signature, and expiration are strictly verified.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from typing import Any

JWT_SECRET = "aegisqa-sandbox-only-secret-key-do-not-use-in-prod"
DEFAULT_TOKEN_TTL_SECONDS = 3600


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def hash_password(password: str, salt: str = "aegisqa-sandbox-salt") -> str:
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 10_000)
    return dk.hex()


def verify_password(password: str, expected_hash: str) -> bool:
    return hmac.compare_digest(hash_password(password), expected_hash)


def create_access_token(
    user_id: int,
    username: str,
    role: str,
    ttl_seconds: int = DEFAULT_TOKEN_TTL_SECONDS,
    secret: str = JWT_SECRET,
) -> str:
    now = int(time.time())
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "sub": str(user_id),
        "user_id": user_id,
        "username": username,
        "role": role,
        "iat": now,
        "exp": now + ttl_seconds,
    }
    header_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    sig = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    return f"{header_b64}.{payload_b64}.{_b64url_encode(sig)}"


def decode_access_token(
    token: str,
    bug_mode: str = "patched",
    secret: str = JWT_SECRET,
) -> dict[str, Any]:
    """Decode and validate a JWT token.

    Raises ValueError if the token is invalid.
    """
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("Malformed JWT token")

    header_b64, payload_b64, sig_b64 = parts
    try:
        header = json.loads(_b64url_decode(header_b64).decode("utf-8"))
        payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
    except Exception as exc:
        raise ValueError("Invalid JWT encoding") from exc

    alg = str(header.get("alg", ""))
    if bug_mode == "vulnerable":
        # DEFECT-03: Accepts alg=none and skips signature verification.
        if alg.lower() == "none" or sig_b64 == "":
            return payload
        # Even for HS256, vulnerable mode omits signature verification.
        return payload

    # Patched mode: strict algorithm, signature, and expiry checks.
    if alg != "HS256":
        raise ValueError(f"Unsupported JWT algorithm: {alg}")

    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    expected_sig = _b64url_encode(
        hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    )
    if not hmac.compare_digest(sig_b64, expected_sig):
        raise ValueError("Invalid JWT signature")

    exp = payload.get("exp")
    if not isinstance(exp, (int, float)) or time.time() > exp:
        raise ValueError("Expired JWT token")

    return payload
