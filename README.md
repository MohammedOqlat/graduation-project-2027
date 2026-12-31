# SCANIX

A security gateway for AI-generated Python code: detect, explain, fix, re-scan and verify.

Yarmouk University - Graduation Project CSE 499, Fall 2026-2027

Detected types: SQL Injection, XSS, Command Injection, Hardcoded Secrets, Weak Cryptography, Path Traversal.

## Services

| Folder | Job | Port |
|---|---|---|
| `analysis` | explains each finding | 8000 |
| `detection` | finds the vulnerabilities | 8001 |
| `dashboard` | saves the scans and shows them | 8002 |
| `remediation` | fixes the code and re-scans it | 8003 |
| `gateway` | receives the code and calls the others | 8004 |

## Setup

You need Python 3.10 or newer and Git.

```
git clone https://github.com/MohammedOqlat/graduation-project-2027.git
cd graduation-project-2027
```

Windows:

```
py -m venv .venv
.venv\Scripts\activate
py -m pip install -r detection/requirements.txt -r analysis/requirements.txt -r remediation/requirements.txt -r gateway/requirements.txt -r dashboard/requirements.txt
```

Linux / macOS:

```
python3 -m venv .venv
source .venv/bin/activate
pip install -r detection/requirements.txt -r analysis/requirements.txt -r remediation/requirements.txt -r gateway/requirements.txt -r dashboard/requirements.txt
```

### AI key (optional)

Create `analysis/.env` with one line:

```
ANTHROPIC_API_KEY=your-key-here
```

Without a key, Analysis uses ready-made backup texts. Never commit this file.

## Run

Windows: double-click `start_all.bat`, or run `.\start_all.bat`.

Linux / macOS: `bash start_all.sh` (Ctrl+C stops everything).

Then open:

- http://127.0.0.1:8004/docs - send code to `POST /scan`
- http://127.0.0.1:8002 - the dashboard

Example body for `POST /scan`:

```json
{"code": "import os\nhost = input()\nos.system('ping ' + host)", "language": "python", "filename": "demo.py"}
```

## Tests

Run inside each of `detection`, `analysis`, `dashboard` and `remediation`:

```
python -m pytest
```

## Evaluation

From the repo root:

```
python evaluation/run_detection.py      # no services needed
python evaluation/run_remediation.py    # needs Detection and Remediation running
```
## Known limitations
- *Quotes:* the fixed statement is written with ast.unparse, which always uses single quotes,
  so "text" becomes 'text'. The code means the same; only the style changes.
- *Formatting:* a fixed statement is rewritten on one line. A comment inside a multi-line statement
  is lost. A comment at the end of the last line is kept.
- *Manual review:* some cases are not fixed on purpose, for example LIKE '%...%' patterns,
  executemany, os.popen, and commands that use shell features.
  