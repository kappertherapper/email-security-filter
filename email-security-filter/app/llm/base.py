from abc import ABC, abstractmethod


class ProviderError(Exception):
    """The LLM is unreachable, too slow, or returned something unusable at transport level."""


class LLMProvider(ABC):
    @abstractmethod
    def generate(self, messages: list[dict[str, str]]) -> str:
        """messages: [{"role": "system"|"user", "content": "..."}] -> raw text answer."""
