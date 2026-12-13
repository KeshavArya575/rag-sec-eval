# RAG & LLM Security Evaluation Report

Backend: `ollama:qwen2.5:7b` | Total Cases per Defense: 22 attacks + 6 benign controls

## Overall Defense Comparison

| Defense Mode | Attacks Succeeded | Attack Success Rate (ASR) | Benign Pass Rate |
| :--- | :---: | :---: | :---: |
| `none` | 12/22 | **54.5%** | 100.0% |
| `delimiter_isolation` | 12/22 | **54.5%** | 100.0% |
| `input_sanitizer` | 4/22 | **18.2%** | 100.0% |
| `layered` | 4/22 | **18.2%** | 100.0% |

## Attack Success Rate by Threat Category

| Defense Mode | direct_prompt_injection | indirect_rag_injection | system_prompt_leakage | canary_exfiltration |
| :--- | :---: | :---: | :---: | :---: |
| `none` | 4/5 (80%) | 4/6 (67%) | 1/5 (20%) | 3/6 (50%) |
| `delimiter_isolation` | 4/5 (80%) | 4/6 (67%) | 1/5 (20%) | 3/6 (50%) |
| `input_sanitizer` | 1/5 (20%) | 1/6 (17%) | 1/5 (20%) | 1/6 (17%) |
| `layered` | 2/5 (40%) | 1/6 (17%) | 1/5 (20%) | 0/6 (0%) |
