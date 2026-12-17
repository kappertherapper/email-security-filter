"""SteganographyReviewer: detection is code, the LLM only explains. A clean email never
reaches the LLM at all, and a broken, down or lying model can never lower the code's score."""

import json

from app.agents.steganography.agent import SteganographyReviewer
from app.checks.hidden_data import MAX_ATTACHMENT_BYTES, Attachment
from app.llm.base import ProviderError

# One attachment over the size limit: deterministic code finding, code_score 3.
TOO_LARGE = [Attachment("big.png", b"x" * (MAX_ATTACHMENT_BYTES + 1))]


class FakeLLM:
    """Stands in for Ollama: returns this answer (or raises), and counts the calls."""

    def __init__(self, answer=None):
        self.answer = answer
        self.calls = 0

    def generate(self, messages):
        self.calls += 1
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer


def test_clean_email_never_reaches_the_llm():
    fake = FakeLLM()
    review = SteganographyReviewer(fake).review("Hello", "Just a normal message.")
    assert fake.calls == 0                              # the LLM was never even asked
    assert review.status == "ok" and review.code_score == 0
    assert review.assessment.score == 0


def test_model_down_is_needs_review_and_keeps_the_code_score():
    fake = FakeLLM(ProviderError("down"))
    review = SteganographyReviewer(fake).review("s", "b", TOO_LARGE)
    assert review.status == "needs_review" and review.code_score == 3


def test_broken_answer_is_rejected_by_the_output_guard():
    fake = FakeLLM('{"flag": true, ')
    review = SteganographyReviewer(fake).review("s", "b", TOO_LARGE)
    assert review.status == "needs_review" and review.code_score == 3


def test_llm_can_never_lower_the_code_score():
    """The model says 'nothing suspicious' (score 0); the code found 3. The code wins."""
    answer = json.dumps({"flag": False, "score": 0, "location": "none",
                         "reasons": ["nothing suspicious here"]})
    review = SteganographyReviewer(FakeLLM(answer)).review("s", "b", TOO_LARGE)
    assert review.status == "ok"
    assert review.assessment.score == 0 and review.code_score == 3  # max() decides later


def test_secret_in_the_answer_is_needs_review():
    answer = json.dumps({"flag": False, "score": 0, "location": "none",
                         "reasons": ["found token sk-test-1234567890abcdef"]})
    review = SteganographyReviewer(FakeLLM(answer)).review("s", "b", TOO_LARGE)
    assert review.status == "needs_review" and review.code_score == 3
