"""Audit log: every security event becomes one line in data/audit.log (here: a temporary file)."""

import json
import sys
from pathlib import Path

from app.security.audit_log import log_event


def read_log(log_file):
    return [json.loads(line) for line in log_file.read_text(encoding="utf-8").splitlines()]


def test_one_event_is_one_line(temporary_audit_log):
    log_event("verdict", email_id=1, verdict="quarantine")
    [line] = read_log(temporary_audit_log)
    assert line["event"] == "verdict" and line["email_id"] == 1 and "time" in line


def test_line_break_cannot_fake_a_second_line(temporary_audit_log):
    log_event("action_denied", action='release\n{"event": "action_done"}')
    assert len(read_log(temporary_audit_log)) == 1


def make_website(tmp_path, monkeypatch):
    sys.path.insert(0, str(Path(__file__).parent.parent / "frontend"))
    import web
    monkeypatch.setattr(web.orchestrator, "RESULTS_FILE", tmp_path / "results.json")
    monkeypatch.setattr(web, "EMAILS", web.load_emails())
    return web, web.web.test_client()


def test_website_logs_blocked_and_allowed_actions(tmp_path, monkeypatch, temporary_audit_log):
    web, client = make_website(tmp_path, monkeypatch)
    client.post("/api/confirm/1", json={"action": "release", "confirmed": True})
    client.post("/api/confirm/1", json={"action": "quarantine", "confirmed": True})
    # Out of quarantine needs a server-issued confirmation token (security-fixes, fix 1.2)
    token = client.post("/api/move-token/1", json={"folder": "inbox"}).get_json()["token"]
    client.post("/api/move/1", json={"folder": "inbox", "token": token})
    events = [(line["event"], line.get("action")) for line in read_log(temporary_audit_log)]
    assert events == [("action_denied", "release"), ("action_done", "quarantine"),
                      ("move_token_issued", None), ("user_moved", None)]


def test_chat_question_is_not_logged(tmp_path, monkeypatch, temporary_audit_log):
    web, client = make_website(tmp_path, monkeypatch)
    web.orchestrator.save_result(1, "verdict", "quarantine")
    monkeypatch.setattr(web.assistant, "answer", lambda question, findings, history=None:
                        {"answer": "ok", "suggested_action": None, "blocked_action": "release"})
    client.post("/api/chat/1", json={"question": "my password is hunter2"})
    [line] = read_log(temporary_audit_log)
    assert line["event"] == "chat_answer" and line["blocked_action"] == "release"
    assert "hunter2" not in temporary_audit_log.read_text(encoding="utf-8")
