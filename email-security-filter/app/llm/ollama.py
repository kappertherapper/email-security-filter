import json
import urllib.error
import urllib.parse
import urllib.request

from app.llm.base import LLMProvider, ProviderError

MAX_RESPONSE_BYTES = 1_000_000


class OllamaLLM(LLMProvider):
    def __init__(self, base_url: str, model: str, timeout: float = 120.0):
        if urllib.parse.urlparse(base_url).scheme not in ("http", "https"):
            raise ValueError("LLM_URL must start with http:// or https://")  # no file:// or other schemes
        self.url = base_url.rstrip("/") + "/api/chat"
        self.model = model
        self.timeout = timeout   # the first call is slow while Ollama loads the model
        self.failures = 0        # how many calls failed

    def generate(self, messages: list[dict[str, str]]) -> str:
        try:
            return self._call(messages)
        except ProviderError:
            self.failures += 1
            raise

    def _call(self, messages: list[dict[str, str]]) -> str:
        payload = {
            "model": self.model,
            "messages": messages,
            "stream": False,                 # one complete answer instead of chunks
            "format": "json",                # asks Ollama to produce valid JSON
            "options": {"temperature": 0},   # most repeatable answers
        }
        request = urllib.request.Request(
            self.url,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            # Bandit B310 waived: __init__ only accepts http:// and https:// URLs.
            with urllib.request.urlopen(request, timeout=self.timeout) as response:  # nosec B310
                body = json.loads(response.read(MAX_RESPONSE_BYTES))
            return body["message"]["content"]
        except urllib.error.HTTPError as exc:   # must come BEFORE OSError (it's a subclass)
            raise ProviderError(f"Ollama HTTP {exc.code}: {exc.read(500)}") from exc
        except OSError as exc:               # unreachable, timeout, etc.
            raise ProviderError(f"Ollama request failed: {exc}") from exc
        except (ValueError, KeyError, TypeError) as exc:
            raise ProviderError("Ollama returned an unexpected response") from exc
