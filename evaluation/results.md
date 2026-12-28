# Detection evaluation results

Date: 29 December 2026

Dataset: 52 Python files. The expected answers are in `labels.json`.

Command: `python evaluation/run_detection.py`

A match means the same vulnerability type and the same line.

| Type | Real problems | Found | Missed | False alarms | Detection rate |
|---|---:|---:|---:|---:|---:|
| Command Injection | 5 | 4 | 1 | 1 | 80.0% |
| Hardcoded Secrets | 5 | 5 | 0 | 0 | 100.0% |
| Path Traversal | 3 | 3 | 0 | 0 | 100.0% |
| SQL Injection | 5 | 4 | 1 | 0 | 80.0% |
| Weak Cryptography | 3 | 3 | 0 | 0 | 100.0% |
| XSS | 5 | 4 | 1 | 0 | 80.0% |
| **All** | **26** | **23** | **3** | **1** | **88.5%** |

## Change in Hardcoded Secrets (same 52 files)

| | Found | False alarms |
|---|---:|---:|
| Before | 2 of 5 | 2 |
| After | 5 of 5 | 0 |

Detection now also checks dictionary keys, dictionary values and function arguments.

## Missed problems

- `cmd_vulnerable_05.py` line 6, `sql_vulnerable_05.py` line 12, `xss_vulnerable_05.py` line 9.

## False alarm

`cmd_safe_05.py`, line 7: reported as Command Injection.

## Limitations

The dataset is small and made of short, single-file examples written for this project. The secret rules were improved after looking at the missed files, so the 100% for Hardcoded Secrets, Weak Cryptography and Path Traversal does not show how Detection performs on new code. A secret value that contains spaces (a passphrase) is not reported. Path Traversal is checked inside one file, for open, send_file and save; a check other than an allow list or startswith is not recognised as validation.
