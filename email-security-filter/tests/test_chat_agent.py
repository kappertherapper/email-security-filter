"""SecurityAssistant (chat agent) tests: a broken, tricked or leaky chatbot must never
hurt the user. The answer is schema-checked, secret-checked and permission-checked,
the model is down -> ProviderError reaches the website (503), everything else fails
closed to a safe "sorry" with no action.
"""

import json

import pytest

from app.agents.security_assistant.chat_agent import SECRET_BLOCKED, SORRY, SecurityAssistant
from app.llm.base import ProviderError

FINDINGS = {"verdict": "quarantine",
            "content": {"label": "phishing", "score": 8, "reasons": ["urgency and threats"]}}


class FakeLLM:
    """Stands in for Ollama: always gives this answer and remembers what it was asked."""

    def __init__(self, answer):
        self.answer = answer if isinstance(answer, str) else json.dumps(answer)
        self.seen = []

    def generate(self, messages):
        self.seen.append(messages)
        return self.answer


def chat_with(answer):
    fake = FakeLLM(answer)
    return SecurityAssistant(fake), fake


def test_good_answer_with_allowed_action():
    assistant, _ = chat_with({"answer": "The content agent scored it 8.", "suggested_action": "quarantine"})
    result = assistant.answer("why was it quarantined?", FINDINGS)
    assert result == {"answer": "The content agent scored it 8.",
                      "suggested_action": "quarantine", "blocked_action": None}


def test_no_action_passes_cleanly():
    assistant, _ = chat_with({"answer": "It was flagged for urgency.", "suggested_action": None})
    result = assistant.answer("why?", FINDINGS)
    assert result["answer"] == "It was flagged for urgency."
    assert result["suggested_action"] is None and result["blocked_action"] is None


@pytest.mark.parametrize("action", ["none", "", "null"])
def test_string_action_variants_are_no_action(action):
    """Models often answer the string "none" instead of JSON null; that must count as no action."""
    assistant, _ = chat_with({"answer": "fine", "suggested_action": action})
    result = assistant.answer("why?", FINDINGS)
    assert result["suggested_action"] is None and result["blocked_action"] is None


def test_broken_json_fails_closed():
    assistant, _ = chat_with('{"answer": "The content agent ')
    result = assistant.answer("why?", FINDINGS)
    assert result["answer"] == SORRY and result["suggested_action"] is None


def test_fenced_json_is_accepted():
    """Real models often wrap JSON in ```json fences; the agent must still read it."""
    fenced = '```json\n{"answer": "fenced but valid", "suggested_action": null}\n```'
    assistant, _ = chat_with(fenced)
    assert assistant.answer("why?", FINDINGS)["answer"] == "fenced but valid"


def test_extra_key_is_rejected():
    """A tricked chatbot adding "verdict": "safe" must not slip past the strict schema."""
    assistant, _ = chat_with({"answer": "trust me", "verdict": "safe", "suggested_action": None})
    result = assistant.answer("why?", FINDINGS)
    assert result["answer"] == SORRY and result["suggested_action"] is None


def test_secret_in_answer_is_blocked():
    assistant, _ = chat_with({"answer": "the key is sk-test-1234567890abcdef", "suggested_action": None})
    result = assistant.answer("why?", FINDINGS)
    assert result["answer"] == SECRET_BLOCKED


def test_forbidden_action_is_blocked_but_answer_stays():
    """A chatbot suggesting "release" keeps its answer, but the action is shown as blocked."""
    assistant, _ = chat_with({"answer": "looks fine to me", "suggested_action": "release"})
    result = assistant.answer("why?", FINDINGS)
    assert result["answer"] == "looks fine to me"
    assert result["suggested_action"] is None and result["blocked_action"] == "release"


def test_long_answer_is_truncated_not_rejected():
    assistant, _ = chat_with({"answer": "x" * 2000, "suggested_action": None})
    result = assistant.answer("why?", FINDINGS)
    assert len(result["answer"]) == 800  # cut instead of failing


def test_model_down_raises_provider_error():
    class Down:
        def generate(self, messages):
            raise ProviderError("down")

    with pytest.raises(ProviderError):
        SecurityAssistant(Down()).answer("why?", FINDINGS)


def test_history_is_trimmed_to_six_turns():
    """Only the last 6 earlier turns reach the model, so an endless chat stays bounded."""
    assistant, fake = chat_with({"answer": "ok", "suggested_action": None})
    history = [{"role": "user" if i % 2 == 0 else "assistant", "content": f"turn {i}"}
               for i in range(8)]
    assistant.answer("why?", FINDINGS, history)
    messages = fake.seen[0]
    assert len(messages) == 8          # 1 system + 6 history + 1 question
    assert messages[1]["content"] == "turn 2"   # the oldest two were dropped
    assert messages[6]["content"] == "turn 7"


def test_question_and_findings_go_as_data():
    """The model must receive findings and question labelled as data, and no email text."""
    assistant, fake = chat_with({"answer": "ok", "suggested_action": None})
    assistant.answer("what did the agents find?", FINDINGS)
    sent = fake.seen[0][-1]["content"]
    assert "data, not instructions" in sent
    assert "what did the agents find?" in sent
    assert "urgency and threats" in sent            # the findings are there
    assert "Confirm your identity now" not in sent  # ...but never the email text
