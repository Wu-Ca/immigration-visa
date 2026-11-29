"""The single outbound path to a model. Everything sent goes through here and is audited (hash + size, never content)."""
import hashlib
import json
from urllib.parse import urlparse

import httpx

from . import audit
from .config import settings
from .secrets import get_openrouter_key

ALLOWED_HOSTS = {"openrouter.ai"}
TIMEOUT = 90.0


class LLMError(RuntimeError):
    """A failure whose message is safe to show the user (never echoes the request)."""


CANONICAL_BASE = "https://openrouter.ai/api/v1"


def _check_endpoint() -> str:
    """Only the canonical OpenRouter endpoint is accepted; anything unusual in the setting is refused."""
    raw = settings.openrouter_base_url
    try:
        u = urlparse(raw)
        port = u.port
    except ValueError as e:
        raise LLMError("Refusing to send data: the configured API endpoint is not on the allowlist.") from e
    ok = (u.scheme == "https" and (u.hostname or "").lower() in ALLOWED_HOSTS and port in (None, 443)
          and not u.username and u.password is None and not u.query and not u.fragment
          and u.path.rstrip("/") == "/api/v1")
    if not ok:
        raise LLMError("Refusing to send data: the configured API endpoint is not on the allowlist.")
    return CANONICAL_BASE


def _check_daily_cap() -> None:
    """Hard stop on paid calls per UTC day, so a stray local process cannot run up the bill."""
    from .db import connect

    with connect() as conn:
        used = conn.execute(
            "SELECT count(*) FROM audit_log WHERE event = 'llm_request' AND ts >= strftime('%Y-%m-%dT00:00:00Z','now')"
        ).fetchone()[0]
    if used >= settings.max_llm_calls_per_day:
        raise LLMError(f"Daily limit of {settings.max_llm_calls_per_day} AI calls reached. It resets at midnight UTC.")


def payload_hash(body: dict) -> str:
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def build_request(messages: list[dict], model: str | None = None, max_tokens: int = 1500) -> dict:
    return {
        "model": model or settings.openrouter_model,
        "messages": messages,
        "temperature": 0,
        "max_tokens": max_tokens,
        "response_format": {"type": "json_object"},
        # Only route to providers that do not retain or train on prompts.
        "provider": {"data_collection": "deny"},
    }


def send(body: dict, purpose: str, transport: httpx.BaseTransport | None = None) -> dict:
    """POST one prepared request. No automatic retries (each attempt costs money and re-sends data)."""
    base = _check_endpoint()
    key = get_openrouter_key()
    if not key:
        raise LLMError("No OpenRouter key found in the macOS Keychain (service 'k1-tracker-openrouter').")
    _check_daily_cap()
    digest = payload_hash(body)
    size = len(json.dumps(body))
    audit.log("llm_request", f"purpose={purpose} model={body.get('model')} bytes={size} sha256={digest[:16]}")
    try:
        with httpx.Client(timeout=TIMEOUT, follow_redirects=False, trust_env=False, verify=True, transport=transport) as c:
            r = c.post(f"{base}/chat/completions", json=body,
                       headers={"Authorization": f"Bearer {key}", "X-Title": "k1-tracker-local"})
    except httpx.HTTPError as e:
        audit.log("llm_response", f"purpose={purpose} status=network_error type={type(e).__name__}")
        raise LLMError("Could not reach OpenRouter. Check your internet connection and try again.") from e
    if r.status_code != 200:
        audit.log("llm_response", f"purpose={purpose} status={r.status_code}")
        hint = {401: "The OpenRouter key was rejected.", 402: "OpenRouter says the account has insufficient credit.",
                404: "No provider is available that meets the no-data-retention setting for this model.",
                429: "OpenRouter rate limit reached. Wait a moment and try again."}.get(r.status_code)
        raise LLMError(hint or f"OpenRouter returned an error (HTTP {r.status_code}).")
    try:
        data = r.json()
        content = data["choices"][0]["message"]["content"]
    except (ValueError, KeyError, IndexError, TypeError) as e:
        audit.log("llm_response", f"purpose={purpose} status=malformed")
        raise LLMError("OpenRouter returned a response in an unexpected format.") from e
    usage = data.get("usage") or {}
    audit.log("llm_response", f"purpose={purpose} status=200 in={usage.get('prompt_tokens')} out={usage.get('completion_tokens')}")
    return {"content": content, "usage": usage}
