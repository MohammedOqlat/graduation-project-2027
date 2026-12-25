# Analysis (Part 2) - SCANIX

Takes one finding from Detection and returns a plain explanation, the impact and a fix recommendation.

Input (one finding):

```json
{"id": 1, "type": "SQL Injection", "cwe": "CWE-89", "language": "python", "line": 21, "severity": "high", "code_snippet": "..."}
```

Output:

```json
{"id": 1, "impact": "...", "explanation": "...", "recommendation": "..."}
```

Supported types: `SQL Injection`, `XSS`, `Command Injection`, `Hardcoded Secrets`, `Weak Cryptography`, `Path Traversal`.
Any other type returns `{"id": ..., "error": "Unsupported vulnerability type: ..."}`.

## Install

Python 3.10 or newer. From the repo root:

```
cd analysis
pip install -r requirements.txt
```

On Windows use `py -m pip install -r requirements.txt` if `pip` is not found.

## Run

From the `analysis` folder:

```
py -m uvicorn main:app --reload
```

The server runs at `http://127.0.0.1:8000`. Open `http://127.0.0.1:8000/docs` to try it in the browser.

| Endpoint | Body | Returns |
|---|---|---|
| `POST /analyze` | one finding | one analysis |
| `POST /analyze-batch` | list of findings | list of analyses, same order |

A finding without `id` or `type` is rejected (`/analyze` returns 422, `/analyze-batch` returns an error item for that finding only).

## Run the tests

From the `analysis` folder:

```
py -m pytest
```

Expected: `25 passed`. The tests never call the real AI, so they need no API key.

## Set up the AI key (optional)

1. Create a file named `.env` inside the `analysis` folder.
2. Put one line in it:

```
ANTHROPIC_API_KEY=your-key-here
```

3. Restart the server.

**NEVER upload the key to GitHub.** `.env` is listed in `.gitignore`, so Git ignores it. Before every commit, check that `.env` is not in the Changes list. If a key was ever pushed, treat it as leaked and create a new one.

## When the AI is not available

The analyzer asks the AI first. If there is no key, the request times out (20 seconds), the AI returns bad output, or any other error happens, it uses the ready-made texts in `backup_texts.py` for the 6 types. The API still answers with the same JSON shape, so nothing breaks downstream. The server prints `Analysis source: LLM` or `Analysis source: backup text` for each request.

For `Hardcoded Secrets`, the secret value in `code_snippet` is replaced with `***` before anything is sent to the AI.

## Files

| File | Purpose |
|---|---|
| `main.py` | FastAPI endpoints |
| `analyzer.py` | AI call, secret masking, fallback logic |
| `backup_texts.py` | Fallback texts for the 6 types |
| `test_analyzer.py`, `test_main.py` | Tests |
| `check_evaluation.py` | Checks `evaluation/` files against `labels.json` (run from the repo root: `py analysis/check_evaluation.py`) |
