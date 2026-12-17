"""Steganography output guard: the reviewer's answer is untrusted until validate_stego_output
accepts it - strict shape, bounded sizes, no secrets, no extra keys from a tricked model."""

import json

import pytest

from app.security.guards import SecurityError, validate_stego_output

GOOD = {"flag": True, "score": 7, "location": "attachment 1 (.png)",
        "reasons": ["hidden data after the PNG end marker"]}


def test_good_answer_is_accepted():
    assessment = validate_stego_output(json.dumps(GOOD))
    assert assessment.flag is True and assessment.score == 7
    assert assessment.location == "attachment 1 (.png)"


def test_fenced_json_is_accepted():
    fenced = "```json\n" + json.dumps(GOOD) + "\n```"
    assert validate_stego_output(fenced).score == 7


def test_broken_json_is_rejected():
    with pytest.raises((SecurityError, ValueError)):
        validate_stego_output('{"flag": true, ')


def test_score_out_of_range_is_rejected():
    bad = {**GOOD, "score": 42}
    with pytest.raises((SecurityError, ValueError)):
        validate_stego_output(json.dumps(bad))


def test_extra_key_is_rejected():
    """A tricked model adding "verdict": "safe" must not slip past the strict schema."""
    bad = {**GOOD, "verdict": "safe"}
    with pytest.raises((SecurityError, ValueError)):
        validate_stego_output(json.dumps(bad))


def test_string_instead_of_bool_is_rejected():
    """strict=True: a real JSON true, never the string "true"."""
    bad = {**GOOD, "flag": "true"}
    with pytest.raises((SecurityError, ValueError)):
        validate_stego_output(json.dumps(bad))


def test_huge_raw_output_is_rejected():
    with pytest.raises(SecurityError):
        validate_stego_output("x" * 4001)


def test_secret_in_the_answer_is_rejected():
    bad = {**GOOD, "reasons": ["found token sk-test-1234567890abcdef"]}
    with pytest.raises(SecurityError):
        validate_stego_output(json.dumps(bad))


def test_verbose_model_is_truncated_not_rejected():
    """A chatty but valid answer is cut to size instead of becoming needs_review."""
    data = {"flag": False, "score": 1, "location": "l" * 500,
            "reasons": ["r" * 500] * 6}
    assessment = validate_stego_output(json.dumps(data))
    assert len(assessment.location) == 200
    assert len(assessment.reasons) == 5
    assert all(len(reason) == 200 for reason in assessment.reasons)
