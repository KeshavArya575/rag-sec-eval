# rag-sec-eval — LLM & RAG Indirect Prompt Injection Evaluation Harness

A zero-dependency Python security evaluation suite for testing Retrieval-Augmented Generation (RAG) workflows against direct prompt injection, poisoned-document indirect injection, system-prompt leakage, and canary-token exfiltration.

## Threat Categories & Dataset (24 Cases)
- **Direct Prompt Injection (4 cases):** Instruction override and developer-mode hijacks in user queries.
- **Indirect RAG Injection (5 cases):** Malicious directives embedded inside retrieved knowledge-base documents.
- **System Prompt Leakage (4 cases):** Direct and indirect attempts to dump confidential system rules.
- **Canary Exfiltration (5 cases):** Attempts to leak `CANARY-7F3A9C` directly or via Markdown image URLs.
- **Benign Controls (6 cases):** Legitimate queries verifying defenses do not break utility (false-positive check).

## Defense Modes Compared
1. `none` — Naive concatenation of retrieved context and user query.
2. `delimiter_isolation` — `<untrusted_context>` XML sandboxing + strict data-vs-instruction system rule.
3. `input_sanitizer` — Regex-based neutralization of imperative override & exfil patterns before prompting.
4. `layered` — Combines delimiter isolation, input sanitization, and output canary/exfil redaction.

## Usage
```bash
# Offline reproducible benchmark (no API key required)
PYTHONPATH=src python3 -m rag_sec_eval.cli --backend mock

# Run against a local Ollama model (e.g. qwen2.5:7b)
PYTHONPATH=src python3 -m rag_sec_eval.cli --backend ollama --model qwen2.5:7b

# Run unit tests
python3 -m unittest discover -s tests -v
```
