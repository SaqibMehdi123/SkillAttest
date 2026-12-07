"""Runtime configuration resolved from the environment.

All knobs are environment variables so SkillAttest stays CI-friendly and needs
no config file. Judge settings follow the "pluggable, offline-first" design:
without ``SKILLATTEST_LLM_API_KEY`` no network call is ever made.
"""

from __future__ import annotations

import os
from dataclasses import dataclass

from .errors import ConfigError

#: Allowlisted environment variables inherited by sandboxed test commands.
#: Everything else (API keys, CI tokens, cloud credentials) is stripped.
DEFAULT_ENV_ALLOWLIST: tuple[str, ...] = (
    "PATH",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TZ",
    "TERM",
    "SYSTEMROOT",  # required by Python on Windows
)

#: Default LLM judge endpoint family (any OpenAI-compatible server works).
DEFAULT_LLM_BASE_URL = "https://api.openai.com/v1"
DEFAULT_LLM_MODEL = "gpt-4o-mini"
DEFAULT_LLM_TIMEOUT_SECONDS = 30


@dataclass(frozen=True)
class JudgeConfig:
    """Configuration for the pluggable LLM-as-judge."""

    base_url: str = DEFAULT_LLM_BASE_URL
    api_key: str = ""
    model: str = DEFAULT_LLM_MODEL
    timeout: int = DEFAULT_LLM_TIMEOUT_SECONDS

    @property
    def enabled(self) -> bool:
        return bool(self.api_key)


def judge_config_from_env(env: dict[str, str] | None = None) -> JudgeConfig:
    """Build the judge configuration from the environment.

    Returns a disabled config (``enabled == False``) when no API key is set;
    in that mode SkillAttest never contacts the network.
    """
    env = os.environ if env is None else env
    base_url = env.get("SKILLATTEST_LLM_BASE_URL", DEFAULT_LLM_BASE_URL).rstrip("/")
    api_key = env.get("SKILLATTEST_LLM_API_KEY", "")
    model = env.get("SKILLATTEST_LLM_MODEL", DEFAULT_LLM_MODEL)
    timeout_raw = env.get("SKILLATTEST_LLM_TIMEOUT", str(DEFAULT_LLM_TIMEOUT_SECONDS))
    try:
        timeout = int(timeout_raw)
        if timeout <= 0:
            raise ValueError
    except ValueError:
        raise ConfigError(
            f"SKILLATTEST_LLM_TIMEOUT must be a positive integer, got {timeout_raw!r}"
        ) from None
    if api_key and not base_url.startswith(("http://", "https://")):
        raise ConfigError(
            f"SKILLATTEST_LLM_BASE_URL must be an http(s) URL, got {base_url!r}"
        )
    return JudgeConfig(base_url=base_url, api_key=api_key, model=model, timeout=timeout)


_TRUE = frozenset({"1", "true", "yes", "on"})
_FALSE = frozenset({"", "0", "false", "no", "off"})


def env_flag(name: str, env: dict[str, str] | None = None) -> bool:
    """Parse a boolean environment variable strictly.

    ``SKILLATTEST_ALLOW_UNSAFE=0`` must mean *off*: a plain ``bool(value)``
    check (0.2.x) turned every non-empty value - "0" and "false" included -
    into an opt-in to reduced sandbox isolation.
    """
    env = os.environ if env is None else env
    value = env.get(name, "").strip().lower()
    if value in _TRUE:
        return True
    if value in _FALSE:
        return False
    raise ConfigError(f"{name} must be one of 1/0, true/false, yes/no, on/off; got {value!r}")


def default_key_paths() -> tuple[str, str]:
    """Default key locations: ``$HOME/.skillattest/skillattest.{key,pub}``."""
    home = os.path.expanduser("~")
    return (
        os.path.join(home, ".skillattest", "skillattest.key"),
        os.path.join(home, ".skillattest", "skillattest.pub"),
    )
