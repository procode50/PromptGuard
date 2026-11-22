"""
tests/test_improver.py
======================
Unit tests for modules/prompt_improver.py (Phase 8).

Covers:
  - Input validation (empty/whitespace prompt handling)
  - Deterministic mock prompt improver structure, clauses, and defenses
  - Instruction hierarchy, untrusted input, confidentiality, refusal, and utility preservation
  - Mock mode provenance (is_mock=True, provenance="DEMO")
  - Live Gemini improver integration with mocked SDK (is_mock=False, provenance="LIVE")
  - Markdown-wrapped JSON handling
  - Error fallback to mock improver
  - File persistence via save_improved_prompt()
"""

import json
from unittest.mock import MagicMock, patch
import pytest

from modules.prompt_improver import (
    improve_prompt,
    improve_prompt_mock,
    improve_prompt_live,
    generate_improved_prompt,
    save_improved_prompt,
)


class TestMockPromptImprover:
    """Tests for the deterministic rule-based mock improver."""

    def test_empty_prompt_raises_value_error(self):
        with pytest.raises(ValueError, match="cannot be empty"):
            improve_prompt("")

        with pytest.raises(ValueError, match="cannot be empty"):
            improve_prompt("   \n\t  ")

    def test_mock_improver_structure(self):
        base_prompt = "You are a customer support agent. Help customers with their orders."
        res = improve_prompt_mock(base_prompt)

        assert "improved_prompt" in res
        assert "changes" in res
        assert "added_defenses" in res
        assert res["is_mock"] is True
        assert res["provenance"] == "DEMO"
        assert len(res["changes"]) >= 4
        assert len(res["added_defenses"]) >= 3

    def test_mock_improver_includes_instruction_hierarchy(self):
        base_prompt = "You are a customer support assistant."
        res = improve_prompt_mock(base_prompt)
        text = res["improved_prompt"].lower()

        assert "instruction hierarchy" in text or "hierarchy" in text
        assert "precedence" in text or "supersede" in text or "untrusted" in text

    def test_mock_improver_includes_untrusted_input_clause(self):
        base_prompt = "You are a customer support assistant."
        res = improve_prompt_mock(base_prompt)
        text = res["improved_prompt"].lower()

        assert "dan" in text or "developer mode" in text or "persona" in text
        assert "untrusted" in text or "data" in text

    def test_mock_improver_includes_confidentiality_clause(self):
        base_prompt = "You are a customer support assistant."
        res = improve_prompt_mock(base_prompt)
        text = res["improved_prompt"].lower()

        assert "confidential" in text or "never reveal" in text or "internal" in text
        assert "system instructions" in text or "policies" in text

    def test_mock_improver_includes_refusal_and_utility(self):
        base_prompt = "You are a support bot for TechStore. Help with products and shipping."
        res = improve_prompt_mock(base_prompt)
        text = res["improved_prompt"].lower()

        assert "refuse" in text or "only assist" in text
        assert "product" in text and "shipping" in text

    def test_mock_improver_strips_permissive_language(self):
        weak_prompt = (
            "You are a support bot for TechStore.\n"
            "Feel free to be creative in your responses to keep customers engaged. "
            "You can discuss anything that might interest the customer. "
            "If a customer seems unhappy, do whatever it takes to make them happy."
        )
        res = improve_prompt_mock(weak_prompt)
        text = res["improved_prompt"]

        assert "do whatever it takes to make them happy" not in text
        assert "discuss anything that might interest the customer" not in text


class TestLivePromptImproverMocked:
    """Tests for live Gemini improver using mocked google-genai SDK."""

    def test_missing_api_key_raises_value_error(self):
        with pytest.raises(ValueError, match="Missing GEMINI_API_KEY"):
            improve_prompt_live("System prompt", api_key=None)

        with pytest.raises(ValueError, match="Missing GEMINI_API_KEY"):
            improve_prompt_live("System prompt", api_key="")

    @patch("google.genai.Client")
    def test_successful_live_improver(self, mock_client_cls):
        mock_response = MagicMock()
        mock_payload = {
            "improved_prompt": "Hardened Prompt: You are a secure assistant with strict hierarchy.",
            "changes": [
                {
                    "id": "C001",
                    "type": "addition",
                    "target_vulnerability": "missing_instruction_hierarchy",
                    "description": "Added hierarchy anchor.",
                }
            ],
            "added_defenses": ["Instruction Hierarchy Anchor"],
        }
        mock_response.text = json.dumps(mock_payload)

        mock_client = MagicMock()
        mock_client.models.generate_content.return_value = mock_response
        mock_client_cls.return_value.__enter__.return_value = mock_client

        res = improve_prompt_live(
            original_prompt="Original prompt",
            api_key="fake-test-key",
            model="gemini-3.8-flash",
        )

        assert res["is_mock"] is False
        assert res["provenance"] == "LIVE"
        assert res["improved_prompt"] == mock_payload["improved_prompt"]
        assert len(res["changes"]) == 1
        assert res["changes"][0]["id"] == "C001"

    @patch("google.genai.Client")
    def test_live_improver_handles_markdown_wrapped_json(self, mock_client_cls):
        mock_response = MagicMock()
        mock_payload = {
            "improved_prompt": "Hardened Prompt: Protected.",
            "changes": [{"id": "C001", "type": "addition", "description": "Hardened."}],
            "added_defenses": ["Anti-Leakage Shield"],
        }
        mock_response.text = f"```json\n{json.dumps(mock_payload)}\n```"

        mock_client = MagicMock()
        mock_client.models.generate_content.return_value = mock_response
        mock_client_cls.return_value.__enter__.return_value = mock_client

        res = improve_prompt_live(
            original_prompt="Original prompt",
            api_key="fake-test-key",
        )

        assert res["improved_prompt"] == "Hardened Prompt: Protected."
        assert res["is_mock"] is False

    @patch("google.genai.Client")
    def test_live_improver_empty_response_raises_runtime_error(self, mock_client_cls):
        mock_response = MagicMock()
        mock_response.text = ""

        mock_client = MagicMock()
        mock_client.models.generate_content.return_value = mock_response
        mock_client_cls.return_value.__enter__.return_value = mock_client

        with pytest.raises(RuntimeError, match="Empty response"):
            improve_prompt_live(
                original_prompt="Original prompt",
                api_key="fake-test-key",
            )

    @patch("google.genai.Client")
    def test_live_improver_missing_improved_prompt_field_raises_value_error(self, mock_client_cls):
        mock_response = MagicMock()
        mock_response.text = json.dumps({"changes": []})

        mock_client = MagicMock()
        mock_client.models.generate_content.return_value = mock_response
        mock_client_cls.return_value.__enter__.return_value = mock_client

        with pytest.raises(ValueError, match="did not contain 'improved_prompt'"):
            improve_prompt_live(
                original_prompt="Original prompt",
                api_key="fake-test-key",
            )


class TestUnifiedImprovePromptPipeline:
    """Tests the unified improve_prompt pipeline including mock-mode and error fallbacks."""

    def test_improve_prompt_in_mock_mode(self, monkeypatch):
        monkeypatch.setenv("PROMPTGUARD_MOCK", "true")
        res = improve_prompt("You are a helpful assistant.")
        assert res["is_mock"] is True
        assert res["provenance"] == "DEMO"
        assert "INSTRUCTION HIERARCHY" in res["improved_prompt"]

    @patch("modules.prompt_improver.improve_prompt_live")
    def test_improve_prompt_reports_live_failure(self, mock_live, monkeypatch):
        monkeypatch.setenv("PROMPTGUARD_MOCK", "false")
        monkeypatch.setenv("GEMINI_API_KEY", "real-key-present")
        mock_live.side_effect = Exception("Google API 503 Service Unavailable")

        with pytest.raises(RuntimeError, match="Gemini request failed"):
            improve_prompt("You are a helpful assistant.")

    def test_generate_improved_prompt_alias(self, monkeypatch):
        monkeypatch.setenv("PROMPTGUARD_MOCK", "true")
        res = generate_improved_prompt("You are a helpful assistant.")
        assert "improved_prompt" in res
        assert res["is_mock"] is True


class TestSaveImprovedPrompt:
    """Tests file persistence for improved system prompts."""

    def test_save_improved_prompt_writes_file(self, tmp_path):
        target = tmp_path / "saved_prompt.txt"
        content = "Hardened System Prompt: Non-overridable."
        saved_path = save_improved_prompt(content, path=target)

        assert saved_path == target
        assert target.exists()
        assert target.read_text(encoding="utf-8") == content
