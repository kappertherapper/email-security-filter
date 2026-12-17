"""Simple terminal chatbot: loads an emails file and asks Ollama if a mail is a valid email.

If the email gets the green light, the user decides whether the orchestrator analyses it.
"""

import json
import sys
import urllib.request
from pathlib import Path

# This file lives in app/agents/security_assistant/, so the project root is 3 levels up.
# Anchoring to the file means the chatbot works no matter which folder you start it from.
PROJECT_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(PROJECT_ROOT))  # makes 'app.core.orchestrator' importable

try:
    from app.core import orchestrator
    from app.agents.security_assistant.chat_agent import SecurityAssistant
    from app.security.guards import SecurityError, check_chat_history, check_chat_message
    analyse_email = orchestrator.analyse_email
    assistant = SecurityAssistant(orchestrator.llm)  # same shared provider as the agents
except ImportError:
    analyse_email = None  # main() prints a friendly message instead of crashing later
    assistant = None

from app.config import LLM_MODEL as MODEL, LLM_TIMEOUT, OLLAMA_URL

OLLAMA = OLLAMA_URL.rstrip("/") + "/api/chat"  # same model + server as the rest of the app
EMAILS_FILE = PROJECT_ROOT / "data" / "test_emails" / "emails.json"  # the test emails to analyse

INSTRUCTION = (
    "You check if a JSON object is a valid email.\n"
    "It is valid when all three are true:\n"
    "- the key 'subject' exists and has text\n"
    "- the key 'body' exists and has text\n"
    "- the key 'from' contains a word with '@'\n"
    "Do not guess. Answer using exactly this format and nothing else:\n"
    "Answer: yes, it is an email, or no, it is not an email\n"
)

def ask_ollama(email_text):
    payload = json.dumps({
        "model": MODEL,
        "messages": [
            {
                "role": "system",
                "content": INSTRUCTION,
            },
            {"role": "user", "content": email_text},
        ],
        "stream": False,
    }).encode()
    request = urllib.request.Request(
        OLLAMA, data=payload, headers={"Content-Type": "application/json"}
    )
    # Bandit B310 waived: OLLAMA is a fixed http:// constant above, never user input.
    with urllib.request.urlopen(request, timeout=LLM_TIMEOUT) as response:  # nosec B310
        data = json.loads(response.read())
    return data["message"]["content"]


def is_valid_email(email_text):
    """Green light only when the model clearly says yes. Fails closed on any error."""
    try:
        answer = ask_ollama(email_text)
    except Exception:
        return False
    return "answer: yes" in answer.strip().lower()


def load_emails():
    """Read the same test emails the website uses (data/test_emails/emails.json)."""
    return json.loads(EMAILS_FILE.read_text(encoding="utf-8"))


def ask_about_result(email):
    """Chat with the Security Assistant about the analysis of one email.

    Like on the website, the assistant only gets the saved findings (data/results.json),
    never the email text. Its suggested actions are never shown or executed here:
    the suggestion printed with the analysis result comes from code (suggested_action below),
    and nothing is ever executed in the terminal.
    """
    findings = orchestrator.load_results().get(str(email["id"]), {})
    findings = {**findings, "sender": email.get("from"), "current_folder": email.get("folder"),
                "attachment_names": [str(name)[:100] for name in email.get("attachments", [])][:10]}
    history = []
    while True:
        question = input("Chatbot: Your question (or quit): ").strip()
        if not question or question.lower() in ("quit", "exit"):
            print("Chatbot: OK, done chatting.")
            return
        try:
            question = check_chat_message(question)  # same input validator as the website
        except SecurityError:
            print("Chatbot: Your message must be 1 to 500 characters.")
            continue
        try:
            answer = assistant.answer(question, findings, check_chat_history(history))
        except Exception:  # model down or unreachable
            print("Assistant: Sorry, I can't answer right now.")
            continue
        history.append({"role": "user", "content": question})
        history.append({"role": "assistant", "content": answer["answer"]})
        print("Assistant:", answer["answer"])
        if answer["blocked_action"]:
            print("Assistant tried to suggest:", answer["blocked_action"], "- blocked by permissions.py.")


def suggested_action(result):
    """Code-derived suggestion, printed with the analysis result. The AI never decides this.

    A flagged email is suspicious but not in quarantine yet (the Verdict Engine only moves
    quarantine verdicts automatically), so the code suggests moving it there. A quarantined
    email is already in quarantine, so the code suggests reporting it as phishing. A
    delivered email needs no action. The suggestion is only a hint: nothing is executed
    in the terminal, the user decides what to do.
    """
    if result.get("verdict") == "flag":
        return "quarantine"
    if result.get("verdict") == "quarantine":
        return "report"
    return None


def process_email(email):
    """The chatbot flow for one email: green light, ask the user, then the orchestrator."""
    email_id = email.get("id")

    if not is_valid_email(json.dumps(email)):
        print("Chatbot: Email", email_id, "is not a valid email. The orchestrator was not called.")
        return

    choice = input("Chatbot: Email " + str(email_id) + " looks valid. Do you want to analyse it? (yes/no) ").strip().lower()
    if choice not in ("yes", "y"):
        print("Chatbot: OK, skipped.")
        return

    email.setdefault("folder", "inbox")  # the orchestrator moves the mail to a folder based on the verdict
    result = analyse_email(email)
    print("Chatbot: Analysis done. Verdict:", result["verdict"],
          "| label:", result["label"], "| score:", result["score"])

    # One line per agent, like the web UI: what each of the three agents found.
    if result.get("rejected"):
        print("Chatbot:  ", result["rejected"])
    for name, found in result.get("agents", {}).items():
        print()
        line = f"Chatbot:   - {name}: {found['label']} (score {found['score']})"
        if "confidence" in found:
            line += f" - the model is {found['confidence']}% confident"
        print(line)
        for reason in found.get("reasons", []):
            print(f"Chatbot:       {reason}")
    print()
    action = suggested_action(result)
    if action:
        print("Chatbot: Suggested action:", action)
    elif result.get("verdict") == "deliver":
        print("Chatbot: Suggested action: none - the email looks legitimate")
    print()

    if assistant is None:
        return
    choice = input("Chatbot: Ask the Security Assistant about this result? (yes/no) ").strip().lower()
    if choice not in ("yes", "y"):
        return
    ask_about_result(email)


def main():
    if analyse_email is None:
        print("Chatbot: Could not import the orchestrator. Run this from the project root.")
        return

    if not EMAILS_FILE.exists():
        print("Chatbot: I cannot find data/test_emails/emails.json.")
        return

    emails = load_emails()
    if not emails:
        print("Chatbot: No emails found in data/test_emails/emails.json.")
        return

    ids = ", ".join(str(email.get("id")) for email in emails)
    print("Chatbot: Hi! I found", len(emails), "emails in data/test_emails/emails.json (ids:", ids + ").")

    while True:
        chosen = input("Chatbot: Which id should I check? (or all) ").strip().lower()

        if chosen == "quit":
            print("Chatbot: Goodbye!")
            return

        to_check = emails if chosen == "all" else [email for email in emails if str(email.get("id")) == chosen]

        if not to_check:
            print("Chatbot: No email with that id.")
            continue

        for email in to_check:
            print()
            process_email(email)


if __name__ == "__main__":
    main()