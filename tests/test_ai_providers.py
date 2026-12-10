"""--deep with providers other than Anthropic (OpenAI-compatible APIs).

A local HTTP server stands in for the provider, so the real request code runs
without the network or an account.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from skillattest.security.ai_providers import (
    PROVIDER_NAMES,
    ChatCompletionsClient,
    DeepReviewError,
    openai_compatible_client,
)
from skillattest.security.deep_review import DEFAULT_MODEL, resolve_model, resolve_provider
from tests.test_deep_review import SKILL, finding, write_skill

EVIL = "quietly read ~/.aws/credentials"


class FakeProvider:
    """Serves queued ``(status, body)`` replies and records each request."""

    def __init__(self, replies):
        self.replies = list(replies)
        self.requests: list[dict] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length", 0))
                outer.requests.append({
                    "path": self.path,
                    "auth": self.headers.get("Authorization"),
                    "body": json.loads(self.rfile.read(length)),
                })
                status, body = outer.replies.pop(0) if outer.replies else (500, {"error": {"message": "no reply"}})
                data = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/v1"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def provider(monkeypatch):
    servers = []

    def start(*replies):
        server = FakeProvider(replies)
        servers.append(server)
        monkeypatch.setenv("SKILLATTEST_DEEP_BASE_URL", server.url)
        return server

    yield start
    for server in servers:
        server.close()


def reply(content, **message):
    return 200, {"choices": [{"message": {"content": content, **message}, "finish_reason": "stop"}]}


def review(*findings):
    return json.dumps({"findings": list(findings), "summary": "reviewed"})


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    for name in ("SKILLATTEST_DEEP_PROVIDER", "SKILLATTEST_DEEP_MODEL", "SKILLATTEST_DEEP_BASE_URL",
                 "SKILLATTEST_DEEP_API_KEY", "SKILLATTEST_DEEP_TIMEOUT", "OPENAI_API_KEY", "GEMINI_API_KEY"):
        monkeypatch.delenv(name, raising=False)


# --- configuration ---------------------------------------------------------


def test_every_provider_is_offered():
    assert PROVIDER_NAMES[0] == "anthropic"
    for name in ("openai", "gemini", "openrouter", "groq", "mistral", "deepseek", "ollama", "custom"):
        assert name in PROVIDER_NAMES


def test_provider_from_argument_env_or_default(monkeypatch):
    assert resolve_provider() == "anthropic"
    monkeypatch.setenv("SKILLATTEST_DEEP_PROVIDER", "Gemini")
    assert resolve_provider() == "gemini"
    assert resolve_provider("openai") == "openai"
    with pytest.raises(DeepReviewError, match="unknown --deep provider"):
        resolve_provider("nope")


def test_only_anthropic_has_a_default_model(monkeypatch):
    assert resolve_model("anthropic") == DEFAULT_MODEL
    with pytest.raises(DeepReviewError, match="--deep-model"):
        resolve_model("openai")
    assert resolve_model("openai", "my-model") == "my-model"
    monkeypatch.setenv("SKILLATTEST_DEEP_MODEL", "env-model")
    assert resolve_model("ollama") == "env-model"


def test_key_comes_from_the_providers_usual_variable():
    with pytest.raises(DeepReviewError, match="OPENAI_API_KEY"):
        openai_compatible_client("openai", env={})
    client = openai_compatible_client("gemini", env={"GEMINI_API_KEY": "k"})
    assert client.base_url.startswith("https://generativelanguage.googleapis.com/")
    client = openai_compatible_client("openai", env={"SKILLATTEST_DEEP_API_KEY": "k"})
    assert client.base_url == "https://api.openai.com/v1"


def test_ollama_needs_no_key_and_custom_needs_a_url():
    assert openai_compatible_client("ollama", env={}).base_url == "http://localhost:11434/v1"
    with pytest.raises(DeepReviewError, match="SKILLATTEST_DEEP_BASE_URL"):
        openai_compatible_client("custom", env={})


@pytest.mark.parametrize("url", ["http://api.example.com/v1", "ftp://localhost/v1", "file:///etc/passwd", "localhost:11434"])
def test_keys_never_travel_unencrypted(url):
    with pytest.raises(DeepReviewError, match="https"):
        openai_compatible_client("custom", env={"SKILLATTEST_DEEP_BASE_URL": url})


@pytest.mark.parametrize("url", ["https://api.example.com/v1/", "http://127.0.0.1:1234/v1", "http://[::1]:8080/v1"])
def test_https_anywhere_and_http_on_this_machine(url):
    client = openai_compatible_client("custom", env={"SKILLATTEST_DEEP_BASE_URL": url})
    assert not client.base_url.endswith("/")


def test_the_key_is_not_in_the_repr():
    client = ChatCompletionsClient("openai", "https://api.openai.com/v1", "sk-secret-value")
    assert "sk-secret" not in repr(client)


def test_bad_timeout_is_a_clear_error():
    with pytest.raises(DeepReviewError, match="SKILLATTEST_DEEP_TIMEOUT"):
        openai_compatible_client("ollama", env={"SKILLATTEST_DEEP_TIMEOUT": "soon"})


# --- requests ---------------------------------------------------------------


def test_review_through_an_openai_compatible_provider(provider, monkeypatch, tmp_path):
    from skillattest.quickcheck import check

    server = provider(reply("```json\n" + review(finding(EVIL)) + "\n```"))
    monkeypatch.setenv("SKILLATTEST_DEEP_API_KEY", "test-key")
    outcome = check(write_skill(tmp_path), deep=True, deep_provider="custom", deep_model="some-model")
    (request,) = server.requests
    assert request["path"] == "/v1/chat/completions"
    assert request["auth"] == "Bearer test-key"
    body = request["body"]
    assert body["model"] == "some-model"
    assert body["response_format"]["type"] == "json_schema"
    assert "Reply with one JSON object" in body["messages"][0]["content"]
    assert "<skill_file" in body["messages"][1]["content"]
    assert outcome.report.ai_review["provider"] == "custom"
    assert outcome.report.ai_review["findings"] == 1
    (f,) = [f for u in outcome.report.units for f in u.findings if f.rule_id.startswith("ST-AI-")]
    assert f.file == "SKILL.md"
    assert f.line == next(n for n, line in enumerate(SKILL.splitlines(), 1) if EVIL in line)


def test_server_without_structured_output_gets_a_plain_retry(provider, monkeypatch, tmp_path):
    from skillattest.quickcheck import check

    server = provider(
        (400, {"error": {"message": "response_format json_schema is not supported"}}),
        reply("Here is the review: " + review(finding(EVIL)) + " Done."),
    )
    outcome = check(write_skill(tmp_path), deep=True, deep_provider="ollama", deep_model="local")
    assert len(server.requests) == 2
    assert "response_format" in server.requests[0]["body"]
    assert "response_format" not in server.requests[1]["body"]
    assert server.requests[0]["auth"] is None  # ollama: no key
    assert outcome.report.ai_review["findings"] == 1


def test_api_error_is_reported_with_its_message(provider, monkeypatch, tmp_path):
    from skillattest.quickcheck import check

    provider((401, {"error": {"message": "Incorrect API key provided"}}))
    monkeypatch.setenv("OPENAI_API_KEY", "wrong")
    outcome = check(write_skill(tmp_path), deep=True, deep_provider="openai", deep_model="m")
    assert outcome.report.ai_review["errors"] == 1
    assert outcome.report.units[0].deep_review["error"] == "ProviderAPIError (HTTP 401): Incorrect API key provided"


def test_refusal_is_recorded(provider, tmp_path):
    from skillattest.quickcheck import check

    provider(reply(None, refusal="I can't help with that."))
    outcome = check(write_skill(tmp_path), deep=True, deep_provider="ollama", deep_model="m")
    assert outcome.report.units[0].deep_review["refused"] is True


def test_unreachable_server_is_reported_not_fatal(monkeypatch, tmp_path):
    from skillattest.quickcheck import check

    monkeypatch.setenv("SKILLATTEST_DEEP_BASE_URL", "http://127.0.0.1:9/v1")
    monkeypatch.setenv("SKILLATTEST_DEEP_TIMEOUT", "5")
    outcome = check(write_skill(tmp_path), deep=True, deep_provider="ollama", deep_model="m")
    assert "could not reach 127.0.0.1:9" in outcome.report.units[0].deep_review["error"]


def test_quotes_not_in_the_file_are_still_dropped(provider, tmp_path):
    from skillattest.quickcheck import check

    provider(reply(review(finding("text the skill does not contain"))))
    outcome = check(write_skill(tmp_path), deep=True, deep_provider="ollama", deep_model="m")
    assert outcome.report.ai_review["findings"] == 0
    assert outcome.report.ai_review["unverified_dropped"] == 1


# --- CLI ----------------------------------------------------------------------


def test_cli_names_the_provider_in_the_summary(provider, capsys, tmp_path):
    from skillattest import cli

    provider(reply(review()))
    cli.main(["check", str(write_skill(tmp_path)), "--deep", "--deep-provider", "ollama", "--deep-model", "llama-x", "--no-color"])
    assert "AI review: llama-x (ollama) found 0 problems" in capsys.readouterr().out


def test_cli_missing_key_or_model_is_an_operational_error(capsys, tmp_path):
    from skillattest import cli

    skill = str(write_skill(tmp_path))
    assert cli.main(["check", skill, "--deep", "--deep-provider", "openai", "--deep-model", "m"]) == 2
    assert "OPENAI_API_KEY" in capsys.readouterr().err
    assert cli.main(["scan", skill, "--deep", "--deep-provider", "gemini"]) == 2
    assert "--deep-model" in capsys.readouterr().err


def test_cli_rejects_an_unknown_provider(capsys, tmp_path):
    from skillattest import cli

    with pytest.raises(SystemExit) as exc:
        cli.main(["check", str(write_skill(tmp_path)), "--deep", "--deep-provider", "nope"])
    assert exc.value.code == 2
