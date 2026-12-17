# Model provenance

The live code uses one model for all three agents and the chatbot. It's set in one place:
`app/config.py` (`LLM_MODEL`, default `llama3.2:3b`), served by a local Ollama.

Recorded on **2026-12-08** from the Ollama on the development machine
(`ollama list`, `ollama show llama3.2:3b`, `ollama show llama3.2:3b --license`, `GET /api/tags`).

| Field | Value |
|---|---|
| Name and tag | `llama3.2:3b` |
| Manifest digest (`/api/tags`) | `sha256:a80c4f17acd55265feec403c7aef86be0c25983ab279d83f3bcd3abbcb5b8b72` (`ollama list` shows the short ID `a80c4f17acd5`) |
| Weights blob (`--modelfile`, `FROM`) | `sha256-dde5aa3fc5ffc17176b5e8bdc82f587b24b2678c6c66101bf7da77af9f7ccdff` |
| Format | GGUF, family `llama`, 3.2B parameters, quantization `Q4_K_M`, context 131072 |
| Pulled on this machine | 2026-11-12 (`modified_at`) |
| Ollama version | 0.40.21 |
| Licence | **Llama 3.2 Community License Agreement** (version release date September 25, 2024) plus the **Llama 3.2 Acceptable Use Policy** — both shipped with the model (`ollama show --license`, 2 licences) |
| Publisher | Meta (named as the distributor in the licence text) |
| Source | Pulled by name from the Ollama model library. TODO: confirm the exact registry URL the team pulled from. |
| Model card reviewed | TODO: a team member reads the Llama 3.2 model card and the use policy (https://www.llama.com/llama3_2/use-policy) and signs off here (name + date). |

## How to check that a machine runs the same model

```powershell
ollama list
```
The ID for `llama3.2:3b` must be `a80c4f17acd5`. If it differs, the model was updated or replaced:
record the new digest here before using it.

## What this does and doesn't prove

- A digest only proves **the same bytes** as the ones recorded here. It doesn't prove the model is
  benign, unbiased or free of backdoors. The agents treat its output as untrusted for that reason
  (schemas, secret checks, highest-score verdict, permission policy).
- Pin by digest, not by tag: `llama3.2:3b` is a tag and can point to new weights after a re-pull.
- **No pickle / ModelScan step applies here.** The model isn't a file in this repository and is
  never loaded by our Python code: Ollama loads GGUF weights itself. Our code has no `pickle`,
  `torch.load` or `joblib` calls (checked in the security audit). If a model file is ever added to
  the repository, scan it (ModelScan or Fickling) and record its SHA-256 here.
- Other models on the machine (for example `llama3:latest`) are not used by the live code.
