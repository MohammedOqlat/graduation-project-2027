# SCANIX threat model (draft)

Date: 30 December 2026

SCANIX is a local prototype: five services that listen on 127.0.0.1 only, for one user on one computer.

## 1. Assets

| Asset | Why it matters |
|---|---|
| Submitted source code | May be private and may contain secrets |
| Secrets inside the code | Passwords, API keys, tokens |
| Scan database (`dashboard/scanix.db`) | Keeps the code, fixed code and findings |
| Anthropic API key | Costs money if stolen |
| Scan results and fixed code | A wrong result or fix can mislead the developer |

## 2. Attack surface

| Entry point | Input |
|---|---|
| Main screen, port 8002 | Pasted code, uploaded `.py` file, file name |
| Dashboard API doors, port 8002 | JSON from the other services |
| Gateway, port 8004 | Code to scan |
| Detection 8001, Remediation 8003, Analysis 8000 | Direct requests from any local program |
| Connection to the AI service | Finding details leave the computer (only when an API key is set) |

## 3. Threats and current controls

| Threat | Control we have | What remains |
|---|---|---|
| Submitted code runs on our computer | Code is only parsed (`ast`), never executed | A very unusual file could still crash the parser |
| XSS in the dashboard from scanned code or file names | All shown values are HTML-escaped | |
| SQL Injection into the scan database | Parameterized queries | |
| A real secret is sent to the AI | Quoted values are masked in "Hardcoded Secrets" findings; only one line per finding is sent | A secret on the line of another finding type is sent unmasked |
| Very large input | 100 KB limit at the Gateway | No limit on the other ports; the main screen reads an upload before the Gateway rejects it |
| Access from another computer | All services listen on 127.0.0.1 | |
| Secrets stored on disk | `*.db` is in `.gitignore` | The database keeps code and secrets in plain text |
| API key leaks | Read from an environment variable, not stored in the code | |
| Text in the code tries to steer the AI explanation | Explanation is escaped and is not executed | The explanation text itself can be wrong or misleading |
| Another web page or local program calls SCANIX | None | No login and no CSRF protection |
| A missed vulnerability or a bad fix gives false confidence | Re-scan after fixing; unfixed items are marked for manual review | Re-scan uses the same rules; developers must still review |

## 4. Scope limits

- Local prototype: not designed to be exposed on a network or the internet.
- No login, users or permissions.
- No HTTPS between the local services.
- Python only, one file at a time, six vulnerability types.

## 5. Next steps

1. Mask secrets in every finding before sending it to the AI.
2. Do not store secret values in the database.
3. Add login and CSRF protection before any shared use.
