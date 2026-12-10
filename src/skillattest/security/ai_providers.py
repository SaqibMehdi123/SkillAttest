"""AI providers for the ``--deep`` review other than Anthropic.

Most AI services speak the OpenAI ``/chat/completions`` protocol, so one small
client covers them all: OpenAI, Google Gemini, OpenRouter, Groq, Mistral,
DeepSeek, a local Ollama, or any other compatible server (``custom``). It uses
only the standard library, so no extra package is needed.

Settings come from the environment, never from the skill under review:

- the provider's usual key variable (``OPENAI_API_KEY``, ``GEMINI_API_KEY``...),
  or ``SKILLATTEST_DEEP_API_KEY`` for any provider;
- ``SKILLATTEST_DEEP_BASE_URL`` to point a provider (or ``custom``) elsewhere;
- ``SKILLATTEST_DEEP_TIMEOUT``, seconds per request (default 600).

Plain ``http://`` is accepted only for this machine (Ollama, LM Studio), so an
API key is never sent unencrypted over a network.
"""

from __future__ import annotations

import ipaddress
import json
import os
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass

from ..errors import SkillAttestError

__all__ = [
    "PROVIDERS",
    "PROVIDER_NAMES",
    "ChatCompletionsClient",
    "DeepReviewError",
    "ProviderAPIError",
    "openai_compatible_client",
]

DEFAULT_TIMEOUT_SECONDS = 600


class DeepReviewError(SkillAttestError):
    """The AI review could not run (package, credentials, provider or settings)."""


@dataclass(frozen=True)
class Provider:
    name: str
    base_url: str
    key_env: str  # "" when the provider needs no key
    label: str


PROVIDERS: dict[str, Provider] = {
    p.name: p
    for p in (
        Provider("openai", "https://api.openai.com/v1", "OPENAI_API_KEY", "OpenAI"),
        Provider("gemini", "https://generativelanguage.googleapis.com/v1beta/openai", "GEMINI_API_KEY", "Google Gemini"),
        Provider("openrouter", "https://openrouter.ai/api/v1", "OPENROUTER_API_KEY", "OpenRouter"),
        Provider("groq", "https://api.groq.com/openai/v1", "GROQ_API_KEY", "Groq"),
        Provider("mistral", "https://api.mistral.ai/v1", "MISTRAL_API_KEY", "Mistral"),
        Provider("deepseek", "https://api.deepseek.com/v1", "DEEPSEEK_API_KEY", "DeepSeek"),
        Provider("ollama", "http://localhost:11434/v1", "", "Ollama (local)"),
        Provider("custom", "", "", "OpenAI-compatible server"),
    )
}

#: Every value ``--deep-provider`` accepts.
PROVIDER_NAMES: tuple[str, ...] = ("anthropic", *PROVIDERS)


class ProviderAPIError(Exception):
    """A failed request. Shaped like the Anthropic SDK's errors (``status_code``,
    ``body.error.message``) so the review reports both the same way."""

    def __init__(self, status: int | None, message: str):
        super().__init__(f"HTTP {status}: {message}" if status else message)
        self.status_code = status
        self.body = {"error": {"message": message}}


def _is_local(host: str) -> bool:
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _check_url(base_url: str) -> str:
    parsed = urllib.parse.urlparse(base_url)
    if parsed.scheme == "https" and parsed.hostname:
        return base_url.rstrip("/")
    if parsed.scheme == "http" and parsed.hostname and _is_local(parsed.hostname):
        return base_url.rstrip("/")
    raise DeepReviewError(
        f"the --deep base URL must be https:// (or http:// on this machine), got {base_url!r}"
    )


def _api_message(raw: str) -> str:
    """The human-readable part of an error response, whatever its shape."""
    try:
        data = json.loads(raw)
    except ValueError:
        return " ".join(raw.split())[:300] or "no details"
    if isinstance(data, list) and data:
        data = data[0]
    if isinstance(data, dict):
        error = data.get("error", data)
        if isinstance(error, dict) and isinstance(error.get("message"), str):
            return " ".join(error["message"].split())[:300]
        if isinstance(error, str):
            return error[:300]
    return " ".join(raw.split())[:300]


class ChatCompletionsClient:
    """Minimal client for an OpenAI-compatible ``/chat/completions`` endpoint."""

    def __init__(self, provider: str, base_url: str, api_key: str = "", timeout: int = DEFAULT_TIMEOUT_SECONDS):
        self.provider = provider
        self.base_url = _check_url(base_url)
        self._api_key = api_key
        self.timeout = timeout

    def __repr__(self) -> str:  # never show the key
        return f"ChatCompletionsClient(provider={self.provider!r}, base_url={self.base_url!r})"

    def complete(self, model: str, system: str, user: str, schema: dict) -> tuple[str, bool]:
        """``(text, refused)``. Asks for JSON matching ``schema``; servers that
        reject structured output get the same request without it (the
        system prompt already describes the JSON)."""
        payload = {
            "model": model,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "response_format": {
                "type": "json_schema",
                "json_schema": {"name": "skill_review", "schema": schema, "strict": True},
            },
        }
        try:
            data = self._post(payload)
        except ProviderAPIError as exc:
            if exc.status_code not in (400, 415, 422):
                raise
            del payload["response_format"]
            data = self._post(payload)
        try:
            choice = data["choices"][0]
            message = choice.get("message") or {}
        except (KeyError, IndexError, TypeError, AttributeError):
            raise ProviderAPIError(None, "the response had no choices") from None
        refused = bool(message.get("refusal")) or choice.get("finish_reason") == "content_filter"
        return str(message.get("content") or ""), refused

    def _post(self, payload: dict) -> dict:
        from .. import __version__

        headers = {"Content-Type": "application/json", "User-Agent": f"skillattest/{__version__}"}
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"
        request = urllib.request.Request(  # noqa: S310 - https, or http to this machine only
            f"{self.base_url}/chat/completions",
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:  # noqa: S310
                raw = response.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")
            raise ProviderAPIError(exc.code, _api_message(detail)) from None
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            reason = getattr(exc, "reason", exc)
            host = urllib.parse.urlparse(self.base_url).netloc
            raise ProviderAPIError(None, f"could not reach {host}: {reason}") from None
        try:
            data = json.loads(raw)
        except ValueError:
            raise ProviderAPIError(None, "the response was not JSON") from None
        if not isinstance(data, dict):
            raise ProviderAPIError(None, "the response was not a JSON object")
        return data


def openai_compatible_client(name: str, env: dict[str, str] | None = None) -> ChatCompletionsClient:
    """The client for provider ``name``, configured from the environment."""
    env = os.environ if env is None else env
    provider = PROVIDERS.get(name)
    if provider is None:
        raise DeepReviewError(f"unknown --deep provider {name!r}; choose one of: {', '.join(PROVIDER_NAMES)}")
    base_url = env.get("SKILLATTEST_DEEP_BASE_URL", "").strip() or provider.base_url
    if not base_url:
        raise DeepReviewError(
            "--deep-provider custom needs SKILLATTEST_DEEP_BASE_URL, for example http://localhost:1234/v1"
        )
    api_key = env.get("SKILLATTEST_DEEP_API_KEY", "").strip()
    if not api_key and provider.key_env:
        api_key = env.get(provider.key_env, "").strip()
    if not api_key and provider.key_env:
        raise DeepReviewError(
            f"--deep-provider {name} needs an API key: set {provider.key_env} (or SKILLATTEST_DEEP_API_KEY)"
        )
    raw_timeout = env.get("SKILLATTEST_DEEP_TIMEOUT", str(DEFAULT_TIMEOUT_SECONDS))
    try:
        timeout = int(raw_timeout)
        if timeout <= 0:
            raise ValueError
    except ValueError:
        raise DeepReviewError(f"SKILLATTEST_DEEP_TIMEOUT must be a positive number of seconds, got {raw_timeout!r}") from None
    return ChatCompletionsClient(name, base_url, api_key, timeout)
