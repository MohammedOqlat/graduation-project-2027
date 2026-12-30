# SCANIX evaluation results

Date: 30 December 2026

# 1. Detection on the test dataset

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

# 2. Remediation on the test dataset

Command: `python evaluation/run_remediation.py` (Detection and Remediation running)

All vulnerable files of the dataset. "Fixed" means the re-scan no longer reports the problem. "Manual" means no automatic fix was made.

| Type | Fixed | Still vulnerable | Manual | Total | Fixed rate |
|---|---:|---:|---:|---:|---:|
| Command Injection | 4 | 0 | 0 | 4 | 100.0% |
| Hardcoded Secrets | 2 | 0 | 3 | 5 | 40.0% |
| Path Traversal | 0 | 0 | 3 | 3 | 0.0% |
| SQL Injection | 2 | 0 | 2 | 4 | 50.0% |
| Weak Cryptography | 0 | 0 | 3 | 3 | 0.0% |
| XSS | 4 | 0 | 0 | 4 | 100.0% |
| **All** | **12** | **0** | **11** | **23** | **52.2%** |

The fixed code compiles for all 23 files that had findings. The re-scan is completely clean for 12 of them. "Compiles" and a clean re-scan do not prove that the program still behaves the same.

`detection/samples_vulnerable.py` (the demo file): 5 of 5 fixed.

Why findings need manual review: Path Traversal and Weak Cryptography have no automatic fix; secrets inside a dictionary, a dictionary key or a function argument are not replaced; SQL values inside a `LIKE '%...%'` pattern are not rewritten.

# 3. AI-generated code (partial: 6 of 24 files)

Only the 6 ChatGPT files are in the repository. The Gemini, Copilot and Claude files are not added yet. Labels were drafted with AI help and are in `ai_generated/labels.json`.

Commands:
`python evaluation/run_detection.py evaluation/ai_generated evaluation/ai_generated/labels.json`
`python evaluation/run_remediation.py evaluation/ai_generated`

| Tool | Files | Real problems (6 types) | Found by SCANIX | False alarms | Fixed by SCANIX |
|---|---:|---:|---:|---:|---:|
| ChatGPT | 6 | 0 | 0 | 0 | Nothing to fix |
| Gemini | not added | | | | |
| Copilot | not added | | | | |
| Claude | not added | | | | |

These 6 files contain none of the 6 labelled types, so no detection rate or fix rate can be calculated from them.

Other issues seen in them, outside the 6 types (see `ai_generated/other_issues.md`): Flask `debug=True` (p2.py) and a possible argument injection into `ping` (p3.py). SCANIX does not check for these.

# 4. Scan time

| What is measured | Files | Average | Slowest |
|---|---:|---:|---:|
| Detection only, test dataset | 52 | 0.5 ms | 2.0 ms |
| Detection only, ChatGPT files | 6 | 0.9 ms | 2.4 ms |
| Remediation request (detect, fix, re-scan), vulnerable files and demo file | 27 | 73 ms | 171 ms |
| Remediation request, ChatGPT files | 6 | 47 ms | 67 ms |

Measured once in a Linux test container with Python 3.12. Times differ between machines. The Analysis step (AI explanation) is not included.
