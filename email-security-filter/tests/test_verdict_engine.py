"""Verdict Engine: the highest score wins, so one agent scoring a phishing email 0 can't make it safe."""

import pytest

from app.core.verdict_engine import decide


@pytest.mark.parametrize("scores, verdict", [
    ([0, 0, 0], "deliver"),
    ([3, 3, 3], "deliver"),
    ([4, 0, 0], "flag"),
    ([6, 1, 2], "flag"),
    ([7, 0, 0], "quarantine"),
    ([10, 10, 10], "quarantine"),
])
def test_score_bands(scores, verdict):
    assert decide(scores) == verdict


def test_one_tricked_agent_scoring_zero_cannot_lower_the_verdict():
    assert decide([0, 9, 2]) == "quarantine"   # the tricked agent said 0, another agent said 9
    assert decide([0, 5, 0]) == "flag"


def test_order_of_agents_does_not_matter():
    assert decide([9, 0, 0]) == decide([0, 0, 9]) == "quarantine"
