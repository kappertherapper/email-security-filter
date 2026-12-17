"""The model address comes from LLM_URL (the course's name); the old OLLAMA_URL still works."""
import importlib

import dotenv
import pytest

from app import config


@pytest.fixture
def load_config(monkeypatch):
    monkeypatch.setattr(dotenv, "load_dotenv", lambda *args, **kwargs: None)  # ignore a local .env
    monkeypatch.delenv("LLM_URL", raising=False)
    monkeypatch.delenv("OLLAMA_URL", raising=False)
    yield lambda: importlib.reload(config)
    monkeypatch.undo()
    importlib.reload(config)  # back to the real settings for the other tests


def test_llm_url_is_used(load_config, monkeypatch):
    monkeypatch.setenv("LLM_URL", "http://llm-host:11434")
    assert load_config().OLLAMA_URL == "http://llm-host:11434"


def test_llm_url_wins_over_ollama_url(load_config, monkeypatch):
    monkeypatch.setenv("LLM_URL", "http://new:11434")
    monkeypatch.setenv("OLLAMA_URL", "http://old:11434")
    assert load_config().OLLAMA_URL == "http://new:11434"


def test_old_ollama_url_still_works(load_config, monkeypatch):
    monkeypatch.setenv("OLLAMA_URL", "http://old:11434")
    assert load_config().OLLAMA_URL == "http://old:11434"


def test_default_is_local_ollama(load_config):
    assert load_config().OLLAMA_URL == "http://localhost:11434"
