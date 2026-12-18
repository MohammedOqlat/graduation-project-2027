# SCANIX Remediation Service

## What it does
Takes Python code and the vulnerabilities found in it, tries to fix each one automatically,
re-scans the fixed code with the Detection service, and reports which fixes really worked.

The idea is: Fix -> Re-scan -> Verify. A finding is marked Fixed only if Detection
no longer reports it after the fix.

The service never changes the user's files. It only returns the fixed code, so the
developer can review it first.

## What goes in
POST /remediate with a JSON body:

| Field | Required | Meaning |
|---|---|---|
| code | yes | the Python source code to fix |
| language | no | only "python" is supported (default) |
| findings | no | the list of findings from Detection. If missing, the service asks Detection itself |

## What comes out
| Field | Meaning |
|---|---|
| fixed_code | the code after the fixes (the same code if nothing could be fixed) |
| results | one item per finding: id, type, line, severity, status, changes (line, before, after), note |
| new_issues | problems found by the re-scan that were not in the original list |
| summary | total, fixed, still_vulnerable, new_issues, verified, score_before, score_after |

Statuses:
Fixed: the fix was applied and the re-scan no longer reports the problem.
Still Vulnerable: the fix did not work, or no automatic fix exists. When the note starts with

  Manual review needed, a human must fix it.

verified is true only when every finding is fixed and the re-scan found no new issues.

## Errors
| Code | Reason |
|---|---|
| 422 | empty code, a language other than python, or code that is not valid Python |
| 502 | the Detection service could not be reached |

## How it works
For each finding, ask the matching fix function (fixers.py) for a fix.
Apply all the fixes to the code and add the imports they need.
Check that the new code is still valid Python. If not, throw the changes away.
Re-scan the new code with Detection.
Compare the re-scan with the original findings to set each status.


## How to run
Detection must be running first, because the re-scan calls it.

cd detection
py -m uvicorn main:app --port 8001

Then, in a second terminal:

cd remediation
py -m pip install -r requirements.txt
py -m uvicorn main:app --port 8003

Open http://127.0.0.1:8003/docs to try it in the browser.

To use another Detection address, set the environment variable DETECTION_URL
(default: http://127.0.0.1:8001/detect).

## Example request
POST http://127.0.0.1:8003/remediate

{
  "code": "import os\nos.system(input())",
  "language": "python"
}

The answer has the fields described in "What comes out".