# Detection evaluation results

Date: 23 December 2026

Dataset: 24 Python files (12 vulnerable, 12 safe), 3 of each per vulnerability type. The expected answers are in `labels.json`.

Command: `python evaluation/run_detection.py`

A match means the same vulnerability type and the same line.

| Type | Real problems | Found | Missed | False alarms | Detection rate |
|---|---:|---:|---:|---:|---:|
| SQL Injection | 3 | 3 | 0 | 0 | 100.0% |
| XSS | 3 | 3 | 0 | 0 | 100.0% |
| Command Injection | 3 | 3 | 0 | 0 | 100.0% |
| Hardcoded Secrets | 3 | 2 | 1 | 0 | 66.7% |
| **All** | **12** | **11** | **1** | **0** | **91.7%** |

## Missed problem

`secrets_vulnerable_02.py`, line 4: the secret is assigned to a dictionary key (`app.config["SECRET_KEY"] = "..."`). Detection checks assignments to variable and attribute names, not to dictionary keys.

## Limitations

The dataset is small and made of short, single-file examples written for this project. These results do not show how Detection performs on large real projects.
