# SafeMail: AI Email Security Filter (group 18)

A webmail website where three AI agents check every email for phishing and scam:

- **Sender & links agent** - checks the sender and every link in the email
- **Content agent** - reads the body and looks for scam patterns
- **Steganography agent** - hunts for hidden data in attachments

A **security-assistant chatbot** answers questions about the results, and a deterministic
**verdict engine** makes the final call: the highest score wins.

One rule runs through the whole project: **the AI suggests, the code decides.** Every model
output is validated by plain code, and a broken, offline or tricked model can never make an
email look safe: the system fails closed to "needs review".

Group project for the Howest course "Cybersecurity in AI".

## Security highlights

- **Prompt-injection resistance**: the agents never see raw attacker text. The sender/link
  agent judges code-made facts (domains, True/False values, brands from our list), the content
  agent only sees text between data markers, and every model answer is schema-validated.
- **Fail closed**: a missing, malformed or suspicious model answer always means "needs
  review", never "safe".
- **Secret-proof output**: answers that look like keys, tokens or passwords are blocked.
- **Local only**: `llama3.2:3b` served by Ollama, no cloud, no API keys, no data leaves the
  machine.
- **Hardened deployment**: read-only filesystem, no shell, all capabilities dropped, published
  only on 127.0.0.1; attachments are analysed in a separate hardened sandbox container
  (off by default).
- **Web security**: access-key protected API, rate limiting, confirmation tokens for
  destructive actions, and an append-only audit log.

## Quick start

Everything lives in the [email-security-filter](email-security-filter/) folder.

```bash
cd email-security-filter
docker compose up --build
```

This starts Ollama, downloads the 2 GB model once, and serves the website at
http://127.0.0.1:5000 (the access key is printed in the app log). Prefer running it without
Docker? See the [project README](email-security-filter/README.md) for the terminal
instructions.

## How one email is processed

- **Input check** - a malformed or oversized email never reaches the agents (fail closed)
- **Three agents** - sender/links on code-made facts, content between data markers (with a
  rag-lite memory of similar past cases), hidden-data detection in code first, the LLM only
  explains
- **Verdict engine** - plain code, the highest agent score wins
- **Action handler** - only quarantine moves automatically; releasing needs a confirmation
  token from the website
- **Audit log** - what happened, and the findings the chatbot may use later

## Tests and CI

```bash
.venv/bin/pytest -v
```

All tests use fakes, except the live-model tests, which skip themselves when Ollama is not
running. Every push runs the full suite plus Bandit (static analysis) and pip-audit
(known vulnerabilities) in [GitHub Actions](.github/workflows/security.yml), against
locked, hash-pinned dependencies.

## Documentation

- [Project README with run instructions](email-security-filter/README.md)
- [Threat model](email-security-filter/docs/threat_model.md)
- [Model provenance](email-security-filter/docs/model_provenance.md)
- [Test set provenance](email-security-filter/data/test_emails/README.md)

## Team

- **Team:** Christy, Kasper, German
- **Model:** `llama3.2:3b` on [Ollama](https://ollama.com) (local, no API keys)
