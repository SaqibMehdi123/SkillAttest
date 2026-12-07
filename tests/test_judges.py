"""Tests for the pluggable LLM judge: config, parsing, offline-first, live endpoint.

The live-endpoint test runs a REAL HTTP server on localhost that speaks the
OpenAI chat-completions protocol - no external network is used.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from skillattest.config import JudgeConfig, judge_config_from_env
from skillattest.errors import ConfigError, JudgeError
from skillattest.testing.judges import JudgeVerdict, LLMJudge, get_judge


class TestJudgeConfig:
    def test_disabled_without_key(self, monkeypatch):
        monkeypatch.delenv("SKILLATTEST_LLM_API_KEY", raising=False)
        cfg = judge_config_from_env()
        assert cfg.enabled is False
        assert get_judge() is None

    def test_enabled_with_key_and_defaults(self, monkeypatch):
        monkeypatch.setenv("SKILLATTEST_LLM_API_KEY", "test-key-123")
        cfg = judge_config_from_env()
        assert cfg.enabled is True
        assert cfg.base_url == "https://api.openai.com/v1"
        assert cfg.model == "gpt-4o-mini"
        assert cfg.timeout == 30

    def test_custom_settings(self, monkeypatch):
        monkeypatch.setenv("SKILLATTEST_LLM_API_KEY", "k")
        monkeypatch.setenv("SKILLATTEST_LLM_BASE_URL", "http://localhost:8000/v1/")
        monkeypatch.setenv("SKILLATTEST_LLM_MODEL", "local-model")
        monkeypatch.setenv("SKILLATTEST_LLM_TIMEOUT", "5")
        cfg = judge_config_from_env()
        assert cfg.base_url == "http://localhost:8000/v1"  # trailing slash stripped
        assert cfg.model == "local-model"
        assert cfg.timeout == 5

    def test_bad_timeout_rejected(self, monkeypatch):
        monkeypatch.setenv("SKILLATTEST_LLM_TIMEOUT", "soon")
        with pytest.raises(ConfigError, match="TIMEOUT"):
            judge_config_from_env()

    def test_non_positive_timeout_rejected(self, monkeypatch):
        monkeypatch.setenv("SKILLATTEST_LLM_TIMEOUT", "0")
        with pytest.raises(ConfigError):
            judge_config_from_env()

    def test_bad_base_url_rejected_only_with_key(self, monkeypatch):
        monkeypatch.setenv("SKILLATTEST_LLM_API_KEY", "k")
        monkeypatch.setenv("SKILLATTEST_LLM_BASE_URL", "ftp://nope")
        with pytest.raises(ConfigError, match="BASE_URL"):
            judge_config_from_env()

    def test_bad_base_url_ok_without_key(self, monkeypatch):
        # offline mode never talks to the endpoint, so the URL is irrelevant
        monkeypatch.delenv("SKILLATTEST_LLM_API_KEY", raising=False)
        monkeypatch.setenv("SKILLATTEST_LLM_BASE_URL", "ftp://nope")
        assert judge_config_from_env().enabled is False

    def test_judge_requires_key(self):
        with pytest.raises(JudgeError):
            LLMJudge(JudgeConfig(api_key=""))


class TestVerdictParsing:
    def test_clean_json(self):
        v = LLMJudge._parse_verdict('{"score": 0.9, "reasoning": "good"}')
        assert v.score == 0.9
        assert v.reasoning == "good"

    def test_fenced_json(self):
        v = LLMJudge._parse_verdict('```json\n{"score": 0.4, "reasoning": "meh"}\n```')
        assert v.score == 0.4

    def test_json_embedded_in_prose(self):
        v = LLMJudge._parse_verdict('Sure! Here: {"score": 0.7, "reasoning": "partial"} hope that helps')
        assert v.score == 0.7

    def test_free_text_is_never_guessed(self):
        # 0.2.x took the first number in free text: "has 3 errors" -> 3 ->
        # clamped to 1.0 -> PASS. A verdict must be explicit JSON.
        for text in ("I would give this 0.65 out of 1.0.", "The output has 3 errors."):
            with pytest.raises(JudgeError):
                LLMJudge._parse_verdict(text)

    def test_out_of_range_score_rejected_not_clamped(self):
        for text in ('{"score": 2.0}', '{"score": 8, "reasoning": "8/10"}', '{"score": -3}'):
            with pytest.raises(JudgeError, match="outside"):
                LLMJudge._parse_verdict(text)

    def test_non_numeric_score_rejected(self):
        for text in ('{"score": "high"}', '{"score": true}'):
            with pytest.raises(JudgeError, match="non-numeric"):
                LLMJudge._parse_verdict(text)

    def test_integer_bounds_accepted(self):
        assert LLMJudge._parse_verdict('{"score": 1}').score == 1.0
        assert LLMJudge._parse_verdict('{"score": 0, "reasoning": "no"}').score == 0.0

    def test_unparseable_raises(self):
        with pytest.raises(JudgeError):
            LLMJudge._parse_verdict("completely unparseable text")


class _FakeOpenAIHandler(BaseHTTPRequestHandler):
    """Serves an OpenAI-compatible /chat/completions response."""

    response_content = '{"score": 0.9, "reasoning": "matches criterion"}'
    status = 200

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.server.last_payload = json.loads(self.rfile.read(length))
        self.server.last_auth = self.headers.get("Authorization")
        body = json.dumps(
            {
                "choices": [
                    {"message": {"content": type(self).response_content}}
                ]
            }
        ).encode()
        self.send_response(type(self).status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):  # silence
        pass


@pytest.fixture()
def fake_judge_server():
    server = HTTPServer(("127.0.0.1", 0), _FakeOpenAIHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()
    server.server_close()


class TestLiveJudgeEndpoint:
    def test_evaluate_against_local_endpoint(self, fake_judge_server):
        cfg = JudgeConfig(
            base_url=f"http://127.0.0.1:{fake_judge_server.server_address[1]}/v1",
            api_key="local-test-key",
            model="test-model",
            timeout=10,
        )
        judge = LLMJudge(cfg)
        verdict = judge.evaluate(
            criterion="Output mentions the reversed string",
            output="stdout:\nolleh\n",
            case_name="reverses text",
        )
        assert isinstance(verdict, JudgeVerdict)
        assert verdict.score == 0.9
        assert "criterion" in verdict.reasoning or verdict.reasoning
        # request shape matches the OpenAI protocol
        payload = fake_judge_server.last_payload
        assert payload["model"] == "test-model"
        assert payload["messages"][0]["role"] == "system"
        assert "reverses text" in payload["messages"][1]["content"]
        assert fake_judge_server.last_auth == "Bearer local-test-key"

    def test_http_error_becomes_judge_error(self, fake_judge_server):
        _FakeOpenAIHandler.status = 500
        _FakeOpenAIHandler.response_content = "server exploded"
        try:
            cfg = JudgeConfig(
                base_url=f"http://127.0.0.1:{fake_judge_server.server_address[1]}/v1",
                api_key="k",
                timeout=10,
            )
            with pytest.raises(JudgeError, match="HTTP 500"):
                LLMJudge(cfg).evaluate(criterion="x", output="y")
        finally:
            _FakeOpenAIHandler.status = 200
            _FakeOpenAIHandler.response_content = '{"score": 0.9, "reasoning": "ok"}'

    def test_unreachable_endpoint_becomes_judge_error(self):
        cfg = JudgeConfig(base_url="http://127.0.0.1:1/v1", api_key="k", timeout=3)
        with pytest.raises(JudgeError, match="unreachable"):
            LLMJudge(cfg).evaluate(criterion="x", output="y")


class TestOfflineFirstGuarantee:
    def test_no_network_without_api_key(self, monkeypatch, tmp_path):
        """Without a key, nothing may even attempt an outbound connection."""
        import urllib.request

        def explode(*args, **kwargs):
            raise AssertionError("network access attempted in offline mode!")

        monkeypatch.delenv("SKILLATTEST_LLM_API_KEY", raising=False)
        monkeypatch.setattr(urllib.request, "urlopen", explode)
        assert get_judge() is None

    def test_config_explicit_env_dict(self):
        cfg = judge_config_from_env({"SKILLATTEST_LLM_API_KEY": "k", "SKILLATTEST_LLM_TIMEOUT": "7"})
        assert cfg.enabled is True
        assert cfg.timeout == 7
