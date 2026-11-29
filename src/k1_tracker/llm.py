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


def _check_endpoint() -> str:
    u = urlparse(settings.openrouter_base_url)
    if u.scheme != "https" or u.hostname not in ALLOWED_HOSTS or u.username or u.port not in (None, 443):
        raise LLMError("Refusing to send data: the configured API endpoint is not on the allowlist.")
    return settings.openrouter_base_url.rstrip("/")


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
    digest = payload_hash(body)
    size = len(json.dumps(body))
    audit.log("llm_request", f"purpose={purpose} model={body.get('model')} bytes={size} sha256={digest[:16]}")
    try:
        with httpx.Client(timeout=TIMEOUT, follow_redirects=False, transport=transport) as c:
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
