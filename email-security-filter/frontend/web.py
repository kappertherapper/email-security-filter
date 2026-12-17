import json
import os
import sys
from pathlib import Path

from flask import Flask, jsonify, request, send_from_directory

# Let Python find the "app" folder that sits next to "frontend".
sys.path.insert(0, str(Path(__file__).parent.parent))

from app.agents.security_assistant.chat_agent import SECRET_BLOCKED, SecurityAssistant
from app.core import orchestrator
from app.core.action_handler import FOLDERS, move_email, report_email
from app.llm.base import ProviderError
from app.security import rate_limit
from app.security.audit_log import log_event
from app.security.auth import HEADER, ensure_key, is_authorised
from app.security.guards import SecurityError, check_chat_history, check_chat_message
from app.security.permissions import TOKEN_SECONDS, is_allowed, issue_token, use_token

FRONTEND_FOLDER = Path(__file__).parent
EMAILS_FILE = FRONTEND_FOLDER.parent / "data" / "test_emails" / "emails.json"  # shared by all agents

assistant = SecurityAssistant(orchestrator.llm)  # the chatbot uses the same Ollama as the agents


def load_emails() -> list[dict]:
    """Read the shared test emails. Every email starts in the inbox, not analysed yet."""
    emails = json.loads(EMAILS_FILE.read_text(encoding="utf-8"))
    for email in emails:
        email["folder"] = "inbox"
        email["verdict"] = None
    return emails


EMAILS = load_emails()


def find_email(email_id: int) -> dict | None:
    return next((e for e in EMAILS if e["id"] == email_id), None)


# ---------------------------------------------------------------------------
# Web routes
# ---------------------------------------------------------------------------

# Flask automatically serves the "static" folder at /static/... (style.css, script.js).
web = Flask(__name__)


@web.before_request
def check_access_key():
    """Every /api/ route needs the shared access key. The page itself and its files are public."""
    if request.path.startswith("/api/") and not is_authorised(request.headers.get(HEADER)):
        log_event("access_denied", path=request.path[:100])
        return jsonify({"error": "Access key missing or wrong."}), 401


LIMITS = {  # requests per minute per client
    "analyse": int(os.environ.get("SAFEMAIL_ANALYSE_PER_MINUTE", "60")),
    "chat": int(os.environ.get("SAFEMAIL_CHAT_PER_MINUTE", "20")),
}


def too_many(route: str):
    """Rate limit: returns a 429 response when this client went over the limit, else None."""
    if rate_limit.allow(request.remote_addr or "unknown", route, LIMITS[route]):
        return None
    log_event("rate_limited", route=route)
    return jsonify({"error": "Too many requests. Wait a minute and try again."}), 429, \
        {"Retry-After": str(rate_limit.WINDOW_SECONDS)}


@web.route("/")
def home():
    return send_from_directory(FRONTEND_FOLDER / "static", "index.html")


@web.route("/api/emails")
def list_emails():
    return jsonify(EMAILS)


@web.route("/api/analyse/<int:email_id>", methods=["POST"])
def analyse(email_id):
    """Check one email: the Orchestrator runs every step and we send back what it found."""
    if limited := too_many("analyse"):
        return limited
    email = find_email(email_id)
    if email is None:
        return jsonify({"error": "Email not found"}), 404

    return jsonify(orchestrator.analyse_email(email))  # all the steps are in app/core/orchestrator.py


def leaves_quarantine(email: dict, folder) -> bool:
    return email["folder"] == "quarantine" and folder in FOLDERS and folder != "quarantine"


@web.route("/api/move-token/<int:email_id>", methods=["POST"])
def move_token(email_id):
    """Step 1 of taking an email out of quarantine: the server gives a one-time confirmation token."""
    email = find_email(email_id)
    folder = (request.get_json(silent=True) or {}).get("folder")
    if email is None or not leaves_quarantine(email, folder):
        return jsonify({"error": "No confirmation is needed for this move."}), 400
    log_event("move_token_issued", email_id=email_id, to_folder=folder)
    return jsonify({"token": issue_token(email_id, "move:" + folder), "expires_in": TOKEN_SECONDS}), 201


@web.route("/api/move/<int:email_id>", methods=["POST"])
def move(email_id):
    """Move an email, but only after the user clicked a button, and only to a known folder.

    Out of quarantine also needs a valid token from /api/move-token (checked on the server).
    """
    email = find_email(email_id)
    data = request.get_json(silent=True) or {}
    folder = data.get("folder")
    if email is None or folder not in FOLDERS:  # default deny: only the known folders
        log_event("move_denied", email_id=email_id, folder=str(folder)[:50])
        return jsonify({"error": "Not allowed"}), 400
    if leaves_quarantine(email, folder) and not use_token(data.get("token"), email_id, "move:" + folder):
        log_event("move_denied", email_id=email_id, folder=folder, reason="no valid confirmation token")
        return jsonify({"error": "Taking an email out of Quarantine needs a fresh confirmation."}), 403
    old_folder = email["folder"]
    move_email(email, folder)  # the Action Handler does the moving
    log_event("user_moved", email_id=email_id, from_folder=old_folder, to_folder=folder)
    return jsonify({"folder": folder})


@web.route("/api/chat/<int:email_id>", methods=["POST"])
def chat(email_id):
    """The chatbot explains one email. It only gets the saved findings, never the email text."""
    if limited := too_many("chat"):
        return limited
    email = find_email(email_id)
    try:
        body = request.get_json(silent=True) or {}
        question = check_chat_message(body.get("question"))
        history = check_chat_history(body.get("history"))
    except SecurityError:  # input validator: wrong format or too long
        log_event("chat_rejected", email_id=email_id)
        return jsonify({"error": "Your message must be 1 to 500 characters."}), 400
    if email is None:
        return jsonify({"error": "Email not found"}), 404

    findings = orchestrator.load_results().get(str(email_id))
    if findings is None:
        return jsonify({"answer": "Click Analyse first, then I can explain the result.",
                        "suggested_action": None, "blocked_action": None})
    try:
        answer = assistant.answer(
            question,
            {**findings, "current_folder": email["folder"], "sender": email["from"],
             "attachment_names": [str(n)[:100] for n in email.get("attachments", [])][:10]},
            history,
        )
    except ProviderError:
        log_event("chat_model_unavailable", email_id=email_id)
        return jsonify({"error": "The AI model is not available right now. Try again later."}), 503
    log_event("chat_answer", email_id=email_id, suggested_action=answer["suggested_action"],
              blocked_action=str(answer["blocked_action"])[:50] if answer["blocked_action"] else None,
              secret_blocked=answer["answer"] == SECRET_BLOCKED)
    return jsonify(answer)


@web.route("/api/confirm/<int:email_id>", methods=["POST"])
def confirm(email_id):
    """The user clicked Confirm on the chatbot's suggestion. Code checks it before anything happens."""
    email = find_email(email_id)
    data = request.get_json(silent=True) or {}
    action = data.get("action")
    if email is None or not is_allowed(action, data.get("confirmed")):  # Permission Policy
        log_event("action_denied", email_id=email_id, action=str(action)[:50],
                  confirmed=data.get("confirmed") is True)
        return jsonify({"error": "This action is not allowed."}), 403

    if action == "quarantine":  # the Action Handler does the moving
        move_email(email, "quarantine")
    else:
        report_email(email)
    log_event("action_done", email_id=email_id, action=action, folder=email["folder"])
    return jsonify({"folder": email["folder"], "reported": email.get("reported", False)})


@web.route("/api/reset", methods=["POST"])
def reset():
    """Put every email back in the inbox and forget the saved results, so you can test again.

    Test tool only: switched off unless SAFEMAIL_ALLOW_RESET=1 (and it needs the access key too).
    """
    global EMAILS
    if os.environ.get("SAFEMAIL_ALLOW_RESET") != "1":
        log_event("reset_denied")
        return jsonify({"error": "Reset is switched off on this server (SAFEMAIL_ALLOW_RESET)."}), 403
    EMAILS = load_emails()
    orchestrator.RESULTS_FILE.unlink(missing_ok=True)
    log_event("reset")
    return jsonify({"ok": True})


if __name__ == "__main__":
    if ensure_key():  # no key configured: made a random one for this run
        print(f"\n  SafeMail access key (type it in the browser when asked): {os.environ['SAFEMAIL_ACCESS_KEY']}\n",
              flush=True)
    # Debug mode (the Werkzeug debugger can run code) is OFF unless SAFEMAIL_DEBUG=1.
    # The server only listens on this computer (127.0.0.1) unless SAFEMAIL_HOST says otherwise.
    web.run(host=os.environ.get("SAFEMAIL_HOST", "127.0.0.1"),
            port=int(os.environ.get("SAFEMAIL_PORT", "5000")),
            debug=os.environ.get("SAFEMAIL_DEBUG") == "1")
