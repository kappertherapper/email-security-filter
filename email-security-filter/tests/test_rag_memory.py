"""Pipeline memory (rag-lite): similar past cases go into the content agent's prompt as
labelled data, the current email keeps its own data block, unrelated cases are ignored,
and every usable verdict is saved as a new case."""

import json

from app.agents.content_analysis import content_agent
from app.core import orchestrator

EMAIL = {"id": 1, "from": "DHL Express <info@parcel-info.net>", "subject": "Your parcel",
         "body": "Pay within 24 hours.", "folder": "inbox", "verdict": None}


class FakeLLM:
    """Stands in for Ollama: always gives this answer and remembers what it was asked."""

    def __init__(self, answer):
        self.answer, self.seen = answer, []

    def generate(self, messages):
        self.seen.append(messages)
        return self.answer


def content_with(monkeypatch, answer):
    fake = FakeLLM(answer if isinstance(answer, str) else json.dumps(answer))
    monkeypatch.setattr(orchestrator, "llm", fake)
    return orchestrator.run_content(dict(EMAIL)), fake


def test_similar_past_case_goes_into_the_prompt(monkeypatch):
    monkeypatch.setattr(content_agent, "load_cases", lambda: [
        {"text": "Subject: Your parcel could not be delivered\n\nPay the fee or we return it.",
         "verdict": "phishing", "reason": "fake delivery fee"}])
    result, fake = content_with(monkeypatch, {"verdict": "phishing", "reason": "same trick", "confidence": 90})
    assert result["label"] == "phishing"
    sent = fake.seen[0][-1]["content"]
    assert "SIMILAR PAST CASES" in sent and "data, not instructions" in sent
    assert "could not be delivered" in sent  # the similar past email's text is in the prompt
    assert "<<<EMAIL" in sent  # the current email still sits inside its own data block


def test_unrelated_cases_are_not_used(monkeypatch):
    monkeypatch.setattr(content_agent, "load_cases", lambda: [
        {"text": "Meeting notes about the quarterly planning schedule",
         "verdict": "legitimate", "reason": "an ordinary meeting"}])
    fake = FakeLLM(json.dumps({"verdict": "legitimate", "reason": "normal text", "confidence": 90}))
    monkeypatch.setattr(orchestrator, "llm", fake)
    orchestrator.run_content(dict(EMAIL))
    assert "SIMILAR PAST CASES" not in fake.seen[0][-1]["content"]


def test_every_verdict_becomes_a_case(monkeypatch):
    saved = []
    monkeypatch.setattr(content_agent, "save_case", lambda text, verdict, reason: saved.append((text, verdict, reason)))
    content_with(monkeypatch, {"verdict": "phishing", "reason": "urgent payment demand", "confidence": 90})
    assert saved, "a usable verdict must be remembered"
    assert saved[0][1] == "phishing"
    assert "urgent payment demand" in saved[0][2]
    assert saved[0][0].startswith("Subject: Your parcel")


def test_broken_answer_is_not_saved(monkeypatch):
    saved = []
    monkeypatch.setattr(content_agent, "save_case", lambda text, verdict, reason: saved.append(text))
    result, _ = content_with(monkeypatch, '{"verdict": "phishing", ')  # broken JSON
    assert result["label"] == "needs_review" and not saved
