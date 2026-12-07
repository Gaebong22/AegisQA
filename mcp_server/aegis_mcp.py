"""AegisQA Model Context Protocol (MCP) Tool Server.

Exposes SSRF-guarded QA and Security verification primitives over MCP (`FastMCP`)
so AI agents (Gemini / LangGraph / IDE clients) can inspect OpenAPI specs,
execute HTTP & concurrency probes, and verify Mode B firewall/Suricata logs.

Run via stdio:
    python -m mcp_server.aegis_mcp
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from typing import Any

import httpx
import yaml

try:
    from mcp.server.mcpserver import MCPServer as _MCPServer
except ImportError:  # pragma: no cover - fallback for mcp 1.x
    from mcp.server.fastmcp import FastMCP as _MCPServer  # type: ignore[no-redef]

from engine.policy_verifier import verify_policy_against_logs
from engine.ssrf_guard import validate_target_url

mcp = _MCPServer("AegisQA-Security-Tools")

# Connection-pooled HTTP client for fast, low-overhead local/sandbox probing
_HTTP_CLIENT = httpx.Client(
    timeout=10.0,
    limits=httpx.Limits(max_connections=32, max_keepalive_connections=16),
)


@mcp.tool()
def fetch_openapi_spec(target_url: str) -> dict[str, Any]:
    """Fetch the OpenAPI JSON schema from an allowlisted target URL."""
    base = validate_target_url(target_url)
    resp = _HTTP_CLIENT.get(f"{base}/openapi.json")
    resp.raise_for_status()
    return resp.json()


@mcp.tool()
def reset_sandbox_target(target_url: str) -> dict[str, Any]:
    """Reset the AegisQA sandbox datastore to a clean deterministic state."""
    base = validate_target_url(target_url)
    resp = _HTTP_CLIENT.post(f"{base}/api/sandbox/reset")
    return {"status_code": resp.status_code, "body": resp.text[:500]}


@mcp.tool()
def probe_http_endpoint(
    target_url: str,
    method: str,
    path: str,
    headers: dict[str, str] | None = None,
    json_body: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Send a single SSRF-guarded HTTP probe and return status + response excerpt."""
    base = validate_target_url(target_url)
    full_url = f"{base}/{path.lstrip('/')}"
    validate_target_url(full_url)

    resp = _HTTP_CLIENT.request(
        method=method.upper(),
        url=full_url,
        headers=headers or {},
        json=json_body,
    )
    try:
        parsed_body: Any = resp.json()
    except Exception:
        parsed_body = resp.text[:500]
    return {
        "method": method.upper(),
        "url": full_url,
        "status_code": resp.status_code,
        "body": parsed_body,
    }


@mcp.tool()
def probe_concurrent_requests(
    target_url: str,
    method: str,
    path: str,
    headers: dict[str, str] | None = None,
    json_body: dict[str, Any] | None = None,
    concurrency: int = 5,
) -> dict[str, Any]:
    """Fire simultaneous identical requests to test idempotency and race conditions."""
    base = validate_target_url(target_url)
    full_url = f"{base}/{path.lstrip('/')}"
    validate_target_url(full_url)
    safe_count = max(1, min(int(concurrency), 20))

    def _one(_: int) -> dict[str, Any]:
        resp = _HTTP_CLIENT.request(
            method=method.upper(),
            url=full_url,
            headers=headers or {},
            json=json_body,
        )
        try:
            body: Any = resp.json()
        except Exception:
            body = resp.text[:300]
        return {"status_code": resp.status_code, "body": body}

    with ThreadPoolExecutor(max_workers=safe_count) as pool:
        results = list(pool.map(_one, range(safe_count)))

    return {
        "method": method.upper(),
        "url": full_url,
        "concurrency": safe_count,
        "status_codes": [r["status_code"] for r in results],
        "responses": results,
    }


@mcp.tool()
def verify_security_policy_logs(
    policy_yaml: str,
    ufw_log: str,
    suricata_eve_jsonl: str,
) -> dict[str, Any]:
    """Mode B MCP Tool: verify firewall policy YAML against UFW and Suricata EVE logs."""
    policy = yaml.safe_load(policy_yaml)
    return verify_policy_against_logs(policy, ufw_log, suricata_eve_jsonl)


if __name__ == "__main__":
    mcp.run()
