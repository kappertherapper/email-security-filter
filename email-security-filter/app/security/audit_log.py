import json
from datetime import datetime

from app.config import STATE_DIR

LOG_FILE = STATE_DIR / "audit.log"


def log_event(event: str, **details) -> None:
    """Add one line {"time": "2026-12-05T12:00:00", "event": "verdict", "email_id": 1, ...}"""
    line = {"time": datetime.now().isoformat(timespec="seconds"), "event": event, **details}
    with LOG_FILE.open("a", encoding="utf-8") as file:
        file.write(json.dumps(line) + "\n")
