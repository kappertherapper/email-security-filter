# SafeMail

An AI email security filter for the "Cybersecurity in AI" course. Three specialised agents
inspect every email (sender + links, content, hidden data), plain code validates everything
they say, and a Verdict Engine makes the final call: deliver, flag or quarantine.

One rule runs through the whole project: **the AI suggests, the code decides.** A broken,
down or tricked model can never make an email look safe, it fails closed to "needs review".

Everything runs locally: a `llama3.2:3b` model served by Ollama, no cloud, no data leaves
the machine.

## Run it from the terminal

Everything below runs from the project root with the project's venv.

```bash
# the website (http://127.0.0.1:5000, the access key is printed in the log)
.venv/bin/python frontend/web.py

# the terminal chatbot: validity check -> analyse -> chat about the result
.venv/bin/python app/agents/security_assistant/chatbot.py

# the standalone rag-lite content agent (memory: data/cases.json)
.venv/bin/python app/agents/content_analysis/content_agent.py
```

The terminal chatbot is the full pipeline in text form: it checks an email is valid,
asks you before analysing, prints every agent's verdict, and then lets you ask the
Security Assistant questions about the result (type `quit` to go back, `quit` again
to leave). Its suggested actions are never executed in the terminal; acting on an
email only happens on the website, after you click Confirm.

## Run it with Docker

```bash
docker compose up --build
```

Starts three services: `ollama` (the model server, the model survives restarts in a
volume), `model-pull` (a one-off job that downloads the 2 GB model) and `app` (the
website in a hardened container: read-only filesystem, no shell, all capabilities
dropped, published only on 127.0.0.1:5000).

## Tests

```bash
.venv/bin/pytest -v          # everything
```

All tests use fakes, except `tests/test_ollama_live.py`, which calls the real model
and needs Ollama running. See the per-file commands in the project Tests note.

## How one email is processed

1. **Input check** - a malformed or oversized email never reaches the agents (fail closed: flag)
2. **Three agents** - each sees only its part: the sender/link agent judges code-made facts,
   the content agent reads text between data markers (with rag-lite memory: the most similar
   past cases from `data/cases.json` go before them as labelled data), the hidden-data agent
   runs code detection first and the LLM only explains (and can only raise the score)
3. **Verdict Engine** - plain code, the highest agent score wins
4. **Action Handler** - only quarantine moves automatically
5. **Audit log + findings** - what happened, and the findings the chatbot may use later

## Project layout

```
frontend/    the website (Flask)          app/llm/       model access (Ollama, mock)
app/core/    orchestrator, verdicts       app/security/  schemas, guards, auth, permissions
app/agents/  the 3 agents + chatbot       data/          test emails, findings, audit log
app/checks/  code-only fact finders       tests/         the test suite
sandbox/     attachment analysis (off by default)
```

## Documentation

- [Threat model](docs/threat_model.md)
- [Model provenance](docs/model_provenance.md)
- [Test set provenance](data/test_emails/README.md)
