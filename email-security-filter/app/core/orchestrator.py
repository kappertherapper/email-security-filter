"""Orchestrator: runs every step for one email, always in the same order.

    1. Input check     - a wrong or oversized email never reaches the agents
    2. The 3 agents    - each one gets only the part of the email it needs
    3. Verdict Engine  - the highest score wins
    4. Action Handler  - only quarantine happens automatically
    5. Audit log + save the findings (for the chatbot)

The website (frontend/web.py) only calls analyse_email(); it doesn't know these steps.
"""
import json
from pathlib import Path

from app.agents.content_analysis import content_agent
from app.agents.content_analysis.content_agent import ask_llm
from app.agents.sender_link.agent import SenderLinkAgent
from app.agents.steganography.agent import SteganographyReviewer
from app.checks.domain_link import check_sender_and_links
from app.checks.hidden_data import MAX_ATTACHMENT_BYTES, Attachment
from app.checks.sandbox_client import scan_attachments
from app.config import LLM_MODEL, LLM_TIMEOUT, OLLAMA_URL, STATE_DIR
from app.core.action_handler import apply_verdict
from app.core.verdict_engine import decide
from app.llm.ollama import OllamaLLM
from app.security.audit_log import log_event
from app.security.guards import SecurityError, check_email, contains_secret
from app.security.schemas import ContentAnswer

DATA_FOLDER = Path(__file__).parent.parent.parent / "data"
ATTACHMENTS_FOLDER = DATA_FOLDER / "test_emails" / "attachments"
RESULTS_FILE = STATE_DIR / "results.json"  # agent findings, for the chatbot

# One label per email, based on the verdict (the website compares it with test_label).
VERDICT_TO_LABEL = {"deliver": "legitimate", "flag": "spam", "quarantine": "phishing"}

# Fields the website adds itself; they are not part of the email, so the input check skips them.
WEBSITE_FIELDS = {"folder", "verdict", "score", "label", "reported"}

llm = OllamaLLM(base_url=OLLAMA_URL, model=LLM_MODEL, timeout=LLM_TIMEOUT)  # set in app/config.py
sender_link_agent = SenderLinkAgent(llm)
stego_agent = SteganographyReviewer(llm)


def ask_content_agent(wrapped_email: str) -> dict:
    """Content agent (Kasper), through the same shared provider as the other agents."""
    return ask_llm(wrapped_email, llm)


# ---------------------------------------------------------------------------
# Saved findings (data/results.json)
# ---------------------------------------------------------------------------

def load_results() -> dict:
    """All saved findings from data/results.json (empty if nothing was analysed yet)."""
    return json.loads(RESULTS_FILE.read_text(encoding="utf-8")) if RESULTS_FILE.exists() else {}


def save_result(email_id: int, key: str, value) -> None:
    """Save one finding in data/results.json, e.g. {"1": {"verdict": ..., "sender_link": {...}}}.

    Each agent saves under its own key, so the chatbot can read every agent's findings later.
    Only findings are saved, never the email text itself.
    """
    results = load_results()
    results.setdefault(str(email_id), {})[key] = value
    RESULTS_FILE.write_text(json.dumps(results, indent=2), encoding="utf-8")


# ---------------------------------------------------------------------------
# The three agents. Each one gets only the part of the email it needs and
# returns at least {"label", "score" 0-10, "reasons"}.
# ---------------------------------------------------------------------------

def needs_review(reason: str) -> dict:
    """The AI was down or gave a broken answer: score 5, so never "safe"."""
    return {"label": "needs_review", "score": 5, "reasons": [reason]}


def run_sender_link(email: dict) -> dict:
    """Sender & Link agent: code turns sender + links into facts, the AI judges only those facts."""
    facts = check_sender_and_links(
        sender=email["from"],
        links=email.get("links", []),
        reply_to=email.get("reply_to"),
        subject=email["subject"],
    )
    result = sender_link_agent.analyse(facts).model_dump()
    return {**result, "warnings": facts["warnings"], "facts": facts}


def run_content(email: dict) -> dict:
    """Content agent: reads the subject + text, with rag-lite memory.

    It answers a verdict + how SURE it is (0-100), so we turn that into a risk score 0-10:
    phishing 90% sure -> 9, legitimate 90% sure -> 1.
    The email goes between data markers, similar past cases go before them as labelled data,
    and the answer must pass ContentAnswer + the secret check. Every usable verdict is saved
    as a case, so the memory grows as the filter works.
    """
    email_text = f"Subject: {email['subject']}\n\n{email['body']}"
    try:
        data = ask_content_agent(content_agent.memory_block_for(email_text)
                                 + content_agent.wrap_email(email["subject"], email["body"]))
        if isinstance(data, dict) and isinstance(data.get("reason"), str):
            data["reason"] = data["reason"][:200]  # cut a long reason instead of failing
        answer = ContentAnswer.model_validate(data)  # wrong shape, extra keys, score 42 -> error
    except Exception:  # Ollama down, broken JSON, wrong shape, ...
        return needs_review("The AI gave no usable answer, so a human should check this email.")
    if contains_secret(answer.reason):  # never show keys or tokens
        return needs_review("The AI's answer looked like it contained a secret, so it was blocked.")
    if answer.verdict == "phishing":
        score = round(answer.confidence / 10)
    else:
        score = round((100 - answer.confidence) / 10)
    content_agent.save_case(email_text, answer.verdict, answer.reason)  # remember this verdict for next time
    return {"label": answer.verdict, "score": score, "reasons": [answer.reason],
            "confidence": answer.confidence}


def read_attachment(name: str) -> bytes:
    """Read at most the size limit + 1 byte, so a huge file is never loaded into memory.

    One byte over the limit is enough for hidden_data.py to report "attachment_too_large".
    """
    with (ATTACHMENTS_FOLDER / Path(name).name).open("rb") as file:
        return file.read(MAX_ATTACHMENT_BYTES + 1)


def run_steganography(email: dict) -> dict:
    """Steganography agent (German): code looks for hidden data, the AI explains what it found."""
    attachments = [Attachment(name, read_attachment(name)) for name in email.get("attachments", [])]
    review = stego_agent.review(email["subject"], email["body"], attachments, scan_attachments(attachments))
    findings = review.report.to_dict()["findings"]  # written by code: kind, where, count, note
    if review.assessment is None:
        return {**needs_review("The AI gave no usable answer, so a human should check this email."),
                "score": max(5, review.code_score), "findings": findings}
    score = max(review.code_score, review.assessment.score)  # the AI can never LOWER the code's score
    return {"label": "hidden_data" if score >= 4 else "nothing_hidden", "score": score,
            "reasons": review.assessment.reasons, "location": review.assessment.location,
            "code_score": review.code_score, "findings": findings}


# ---------------------------------------------------------------------------
# The whole pipeline for one email
# ---------------------------------------------------------------------------

def analyse_email(email: dict) -> dict:
    """Run all steps on one email. Updates the email (verdict, score, label, folder) and returns the result."""
    email_id = email["id"]

    # Step 1: the Input Validator. A wrong or oversized email never reaches the agents (fail closed: flag).
    try:
        check_email({key: value for key, value in email.items() if key not in WEBSITE_FIELDS})
    except SecurityError as error:
        rejected = f"This email was not given to the agents because it failed the input check ({error})."
        email["verdict"], email["score"], email["label"] = "flag", 5, VERDICT_TO_LABEL["flag"]
        save_result(email_id, "verdict", "flag")
        save_result(email_id, "input_check", rejected)
        log_event("email_rejected", email_id=email_id, reason=str(error)[:200])
        return {"verdict": "flag", "folder": email["folder"], "score": 5,
                "label": email["label"], "agents": {}, "rejected": rejected}

    # Step 2: the three agents, each on its own part of the email.
    failures_before = llm.failures
    agents = {
        "sender_link": run_sender_link(email),
        "content": run_content(email),
        "steganography": run_steganography(email),
    }
    model_unavailable = llm.failures > failures_before  # the model was down: verdict stays fail-closed

    # Step 3: the Verdict Engine decides. The HIGHEST score of all agents wins.
    scores = [found["score"] for found in agents.values()]
    verdict = decide(scores)
    email["verdict"] = verdict
    email["score"] = max(scores)
    email["label"] = VERDICT_TO_LABEL[verdict]

    # Step 4: the Action Handler moves it. Only quarantine happens automatically.
    apply_verdict(email, verdict)

    # Step 5: write it in the audit log, and save the findings for the chatbot (not the raw facts).
    log_event("verdict", email_id=email_id, verdict=verdict, folder=email["folder"],
              scores={name: found["score"] for name, found in agents.items()},
              needs_review=[name for name, found in agents.items() if found["label"] == "needs_review"],
              model_unavailable=model_unavailable)
    save_result(email_id, "verdict", verdict)
    for name, found in agents.items():
        save_result(email_id, name, {key: value for key, value in found.items() if key != "facts"})

    return {"verdict": verdict, "folder": email["folder"], "score": email["score"],
            "label": email["label"], "agents": agents, "model_unavailable": model_unavailable}
