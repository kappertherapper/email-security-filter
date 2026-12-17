import os
from pathlib import Path

from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().parents[1] / ".env")

OLLAMA_URL = os.getenv("LLM_URL") or os.getenv("OLLAMA_URL", "http://localhost:11434")
LLM_MODEL = os.getenv("LLM_MODEL", "llama3.2:3b")
LLM_TIMEOUT = float(os.getenv("LLM_TIMEOUT", "120"))

# Where the app writes results.json and audit.log
STATE_DIR = Path(os.getenv("SAFEMAIL_STATE_DIR", str(Path(__file__).resolve().parents[1] / "data")))

# Sandbox container that runs steganalysis tools on attachments. Empty = not used.
SANDBOX_URL = os.getenv("SANDBOX_URL", "")
SANDBOX_TIMEOUT = float(os.getenv("SANDBOX_TIMEOUT", "30"))
