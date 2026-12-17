import os

from app import config  # also reads the .env file
from app.llm.base import LLMProvider
from app.llm.mock import MockLLM
from app.llm.ollama import OllamaLLM


def create_llm_provider() -> LLMProvider:
    name = os.getenv("LLM_PROVIDER", "mock")
    if name == "mock":
        return MockLLM(os.getenv("MOCK_MODE", "normal"))
    if name == "ollama":
        return OllamaLLM(base_url=config.OLLAMA_URL, model=config.LLM_MODEL, timeout=config.LLM_TIMEOUT)
    raise NotImplementedError(f"LLM provider '{name}' is not implemented yet")
