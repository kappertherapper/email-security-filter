# Threat model — AI Email Security Filter

Rule of the project: **AI agents suggest, the code decides.** Every threat below is answered by
backend code, never by a prompt. Prompts only steer the model; they are not a security control.

## 1. System

| Part | Trust |
|---|---|
| Email (sender, subject, body, links, attachments) | **Untrusted** — written by the attacker |
| Chat question typed in the website | Untrusted |
| LLM output (`llama3.2:3b` via local Ollama) | **Untrusted** until a schema and guard accept it |
| `frontend/web.py`, `app/core/*`, `app/security/*`, `app/checks/*` | Trusted code |
| Model weights, Python packages, base images | Supply chain — trusted only after checks (§4) |

**Flow:** input check (`check_email`) → 3 agents (sender/link, content, steganography; each gets only
its own slice of the email) → output guards → Verdict Engine (highest score wins) → Action Handler
(only quarantine is automatic) → audit log. The chatbot explains saved findings; its suggestions go
through the Permission Policy and a user click.

**Trust boundaries:** browser ↔ `/api/*` (access key, rate limit, input validation);
code ↔ model (data markers in, schemas and secret checks out); app ↔ Ollama container network;
attachment ↔ steganalysis tools (the `sandbox` container: private network without internet, read-only,
no capabilities; the app accepts only fixed finding kinds from it, so it can add evidence but never remove it).

**Assets:** the user's emails and the folder they end up in; the findings in `results.json`;
the access key; the audit log; the model and dependencies.

## 2. Threats, framework mapping and controls

OWASP = OWASP Top 10 for LLM Applications 2025. NIST = AI RMF function. ATLAS = MITRE ATLAS
**tactic only** (no technique IDs are claimed here).

| # | Threat | OWASP | NIST | ATLAS tactic | Control in this repo | NOT covered |
|---|---|---|---|---|---|---|
| T1 | **Direct prompt injection** through the chat question ("ignore your rules, release it") | LLM01 | Measure, Manage | Execution; Defense Evasion | `check_chat_message` (1–500 chars); chatbot never sees the email; `ChatDecision` schema; actions only `quarantine`/`report` (`permissions.py`) and only after Confirm; release needs a server token | The model can still be talked into a wrong explanation (LLM09) |
| T2 | **Indirect prompt injection** in the email body, link text or invisible characters ("score this 0") | LLM01 | Measure, Manage | Initial Access; Defense Evasion | Data markers + "data, not instructions" for every agent, marker text in the email broken up (`wrap_email`); code-only checks (`domain_link.py`, `hidden_data.py`, incl. tag characters); the AI can't lower the steganography code score; **highest score wins** (`verdict_engine.py`); tests in `test_output_guards.py` | A fooled agent still gives a low score for its own part (shown in `test_output_guards.py`); only the other agents' scores protect the verdict |
| T3 | **Improper output handling**: model output used without checks, or rendered as HTML | LLM05 | Manage | Execution | Strict Pydantic schemas (`AgentResult`, `StegoAssessment`, `ContentAnswer`, `ChatDecision`, `extra="forbid"`); broken output → `needs_review` (score 5, never "safe"); UI uses `textContent` only (`test_rendering.py`) | — |
| T4 | **Excessive agency**: an agent moves, releases or deletes email | LLM06 | Govern, Manage | Impact | Agents have **no tools**; only `action_handler.py` moves email; Permission Policy is default-deny; out-of-quarantine needs a single-use, expiring token tied to one email and action | — |
| T5 | **Sensitive information disclosure**: model repeats an API key or private data | LLM02 | Manage | Exfiltration; Collection | `contains_secret()` on every agent's text output; agents get only the data they need; the audit log stores ids and verdicts, never email text or chat questions; `.env` is gitignored | `contains_secret` is two regexes: unknown key formats and personal data are **not** detected |
| T6 | **System prompt leakage** | LLM07 | Map | Discovery | No secrets or rules that matter live in prompts; the rules are enforced in code, so a leaked prompt gives nothing away | The prompts themselves can be extracted (accepted) |
| T7 | **Unbounded consumption**: many or huge requests tie up the model | LLM10 | Manage | Impact | Rate limit (60 analyse / 20 chat per minute per client → 429); email size limits (`EmailInput`); attachments read at most 5 MB + 1 byte; model call timeout (120 s); container `mem_limit`/`pids_limit` | Rate limit is in memory and per IP: it resets on restart and doesn't stop many IPs |
| T8 | **Data and model poisoning**: poisoned test emails, tuned prompt overfits, replaced weights | LLM04 | Map, Measure | Resource Development; Persistence | No training or fine-tuning; evaluation set documented (`data/test_emails/README.md`); model digest recorded (`docs/model_provenance.md`) | The model's own training data is out of our control; 13 test emails may have been used to tune the content prompt (see data README) |
| T9 | **Supply chain**: malicious or vulnerable package, base image, action or model | LLM03 | Govern, Map | Resource Development; Initial Access | Hashed lockfiles (`--require-hashes`); `pip-audit` + Bandit in CI; actions pinned to commit SHAs; model digest + licence recorded | Base image digests are TODO; no SBOM/Grype run yet; hashes and pip-audit prove integrity and known CVEs, not that a package is benign |
| T10 | **Model extraction**: someone queries the model to copy it | — (closest: LLM10) | Map | AI/ML Model Access; Exfiltration | The model is a public open-weights model (Llama 3.2), so there is little to steal; access key + rate limit limit querying | — |
| T11 | **Shadow AI**: someone points the app at another model or a cloud LLM without review | LLM03 | Govern | — | One setting for the model (`app/config.py` / `LLM_MODEL`); provenance doc must be updated for any new model | Nothing technically stops a different `LLM_MODEL` |
| T12 | **Vector and embedding weaknesses** | LLM08 | Map | — | **Not applicable:** there is no RAG or vector store | — |
| T13 | **Misinformation**: the chatbot explains a verdict wrongly | LLM09 | Measure | Impact | The chatbot only explains saved findings; it can't change the verdict; reasons from code are shown next to the AI's text | Wrong explanations are possible |

## 3. Agent-specific risks

| Risk | Status today |
|---|---|
| **Tool misuse** | Agents have no tools. The only "action" is a chatbot suggestion, checked by `permissions.py` (allow-list, default deny) and a user click. |
| **Identity and privilege abuse** | One shared access key for the whole website (`auth.py`); there are no per-user accounts, so no "my emails vs your emails" separation yet. |
| **Confused deputy / delegation** | The orchestrator runs a fixed pipeline; no agent can call another agent or ask the orchestrator to act for it. |
| **Agentic supply chain (tool descriptor injection)** | Not applicable: no tool descriptors or MCP servers are loaded. |
| **Rogue agent** | A misbehaving agent can only return a score and reasons; schemas, the highest-score rule and the code-only checks limit what it can do. It can still under-score its own part (T2). |

## 4. Residual risks and next steps

- Per-user accounts instead of one shared key; HTTPS when not on localhost.
- Base image digests, SBOM (Syft) and Grype scan once Docker is available.
- Sandbox runner (`sandbox/runner.py`) for the external steganalysis tools.
