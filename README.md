# AI Security Scanner for Python

> 📚 **NextWork learning project.** This is a practice project I built while working through NextWork's [AI Security Scanner for Python](https://nextwork.ai/projects/7303f8f5-e0c4-5469-8727-b19d56edf6f5) guide. It is part of my **Learning** portfolio and is fully separate from my production projects.

**Category:** Learning › AI Security  
**Status:** ✅ Completed

**Proof:** Official NextWork write-up: [web](https://nextwork.ai/build_a_rag_api_with_fastapi_sfitz9111/docs/7303f8f5-e0c4-5469-8727-b19d56edf6f5) · [PDF](proof/ai-security-scanner-for-python.pdf)

## Overview

This command-line tool sends each Python file, with line numbers, to an LLM along with a security-expert prompt. It parses the JSON findings (line, type, severity, fix) and prints them sorted by severity with colors. `samples/vulnerable_app.py` has 4 planted bugs (SQL injection, MD5 password hashing, shell injection, and a hard-coded key). `samples/safe_app.py` is the fixed version.

## Summary

The CLI finds all 4 planted vulnerabilities with exact lines, an LLM reviews each one and writes the fix, and severities are color-coded (secret mission). The LLM is a local Ollama model instead of Gemini, with the same prompt and JSON contract.

The checks behind this are in [`docs/verification.txt`](docs/verification.txt).

## Skills & tools

LLM-assisted code review, Prompt engineering, Python security, Ollama, CLI design, pytest

## What I built

- `scanner.py`: the CLI (`python scanner.py <file|dir> [--json]`) with color-coded severities.
- `samples/`: the vulnerable and fixed sample files.
- `test_scanner.py`: the static detector (4/4 on the vulnerable file, 0 on the fixed one) plus the LLM review of each finding.
- `docs/scan-output.txt`: real scanner output from the verification run.

## How to run

```bash
ollama pull qwen2.5:1.5b
pip install ollama pytest
python scanner.py samples/
FORCE_COLOR=1 python scanner.py samples/vulnerable_app.py
```

## Verification

I ran the verification command on 2026-12-02. The full output is in [`docs/verification.txt`](docs/verification.txt).

```bash
mkdir -p docs && FORCE_COLOR= PATH=/workspace/nextwork-portfolio/.venv/bin:$PATH python scanner.py samples/ | tee docs/scan-output.txt && PATH=/workspace/nextwork-portfolio/.venv/bin:$PATH python -m pytest -q -s -p no:cacheprovider test_scanner.py
```

## Notes

**What I learned:** my first version sent whole files to the 1.5B model and asked it for findings. It reported 10 "issues" in the vulnerable file and 16 in the fixed file, mostly hallucinated. Grounding fixed it: an AST pass finds candidates with exact line numbers, and the model only confirms each one and writes the fix. Now the fixed file reports 0 and the vulnerable file reports exactly the 4 planted bugs. A bigger model like Gemini can do more of the discovery itself, but grounding still cuts false positives. The model's fix text still needs a human review: in one run it suggested replacing MD5 with SHA-256 for passwords, which is also wrong (use scrypt, bcrypt, or Argon2, as in `samples/safe_app.py`).

**Model/provider substitution:** the guide calls the Gemini API. I didn't create a Google AI Studio key, so `ask_llm()` calls a local open model through Ollama with the same prompt and JSON contract.

---

Original project: <https://nextwork.ai/projects/7303f8f5-e0c4-5469-8727-b19d56edf6f5> · Part of my NextWork Learning portfolio ([hub](https://github.com/SFitz911/nextwork-portfolio)).
