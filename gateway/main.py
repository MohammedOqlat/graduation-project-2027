# main.py
# ------------------------------------------------------------
# SCANIX - Gateway (the "manager" program)
#
# What this file does:
#   - Starts a FastAPI web server on port 8004.
#   - POST /scan receives the code, then visits the other parts IN ORDER:
#       1. Detection    (port 8001)  finds the problems
#       2. Dashboard    (port 8002)  saves the scan
#       3. Analysis     (port 8000)  explains each problem
#       4. Dashboard    (port 8002)  saves each explanation
#       5. Remediation  (port 8003)  fixes the code and re-scans it
#       6. Dashboard    (port 8002)  saves each status (Fixed / Still Vulnerable)
#   - Returns one answer that contains everything.
#
# How to run (from inside the gateway folder):
#       python main.py
# Then open the test page:  http://127.0.0.1:8004/docs
# ------------------------------------------------------------

import os                                   # to read the addresses from environment variables

import httpx                                # to send requests to the other parts
import uvicorn                              # the server that runs FastAPI
from fastapi import FastAPI, HTTPException  # the framework, and the error we send back to the user
from pydantic import BaseModel              # describes the JSON body that /scan accepts

app = FastAPI(title="SCANIX Gateway")       # create the application

# ---------- The addresses of the other parts (can be changed with environment variables) ----------
DETECTION_URL = os.environ.get("DETECTION_URL", "http://127.0.0.1:8001")
ANALYSIS_URL = os.environ.get("ANALYSIS_URL", "http://127.0.0.1:8000")
DASHBOARD_URL = os.environ.get("DASHBOARD_URL", "http://127.0.0.1:8002")
REMEDIATION_URL = os.environ.get("REMEDIATION_URL", "http://127.0.0.1:8003")


class ScanRequest(BaseModel):
    """The JSON body of POST /scan."""
    code: str                               # the code to scan
    language: str = "python"                # only "python" is supported for now
    filename: str = "pasted_code.py"        # the name shown on the dashboard


# ============================================================
# PART 1: One small helper for each step
# ============================================================

def detect(code, language):
    """Step 1: ask Detection for the list of findings."""
    response = httpx.post(DETECTION_URL + "/detect", json={"code": code, "language": language}, timeout=15)
    response.raise_for_status()             # an error status (4xx / 5xx) raises an error
    return response.json()["findings"]      # Detection answers {"findings": [...], ...}


def analyze(findings):
    """Step 3: ask Analysis to explain every finding. Returns a list (same order as findings)."""
    # First try the batch door (all findings in ONE request)
    response = httpx.post(ANALYSIS_URL + "/analyze-batch", json=findings, timeout=60)
    if response.status_code == 200:
        return response.json()
    # If the batch door does not exist yet (404), ask one finding at a time instead
    results = []
    for finding in findings:
        one = httpx.post(ANALYSIS_URL + "/analyze", json=finding, timeout=60)
        one.raise_for_status()
        results.append(one.json())
    return results


def remediate(code, language, findings):
    """Step 5: ask Remediation to fix the code (it re-scans through Detection by itself)."""
    response = httpx.post(
        REMEDIATION_URL + "/remediate",
        json={"code": code, "language": language, "findings": findings},
        timeout=60,
    )
    response.raise_for_status()
    return response.json()


def save_scan(filename, findings):
    """Step 2: save the scan on the Dashboard. Returns {"scan_id", "score", "finding_ids"}."""
    response = httpx.post(
        DASHBOARD_URL + "/api/scans",
        json={"filename": filename, "findings": findings},
        timeout=15,
    )
    response.raise_for_status()
    return response.json()


def save_analysis(finding_db_id, analysis):
    """Step 4: save one explanation on the Dashboard."""
    httpx.post(
        DASHBOARD_URL + "/api/analysis",
        json={
            "finding_id": finding_db_id,
            "impact": analysis.get("impact", ""),
            "explanation": analysis.get("explanation", ""),
            "recommendation": analysis.get("recommendation", ""),
        },
        timeout=15,
    ).raise_for_status()


def save_status(finding_db_id, status):
    """Step 6: save one status (Fixed / Still Vulnerable ...) on the Dashboard."""
    httpx.patch(
        DASHBOARD_URL + "/api/findings/" + str(finding_db_id) + "/status",
        json={"status": status},
        timeout=15,
    ).raise_for_status()


# ============================================================
# PART 2: The door that runs the whole flow
# ============================================================

@app.post("/scan")                          # POST http://127.0.0.1:8004/scan
def scan(request: ScanRequest):
    if not request.code.strip():            # empty code: nothing to scan
        raise HTTPException(status_code=422, detail="Code is empty")

    warnings = []                           # problems that did not stop the scan (shown to the user)

    # ----- Step 1: Detection (if this fails, we cannot continue) -----
    try:
        findings = detect(request.code, request.language)
    except httpx.HTTPStatusError as error:  # Detection answered with an error (for example invalid code)
        raise HTTPException(status_code=422, detail="Detection error: " + error.response.text)
    except httpx.HTTPError as error:        # Detection is not running
        raise HTTPException(status_code=502, detail="Cannot reach Detection (port 8001): " + str(error))

    if not findings:                        # no problems: nothing more to do
        return {"scan_id": None, "findings": [], "remediation": None, "warnings": ["No vulnerabilities found."]}

    # ----- Step 2: save the scan on the Dashboard -----
    scan_id = None                          # stays None if the Dashboard is not available
    db_ids = []                             # the database id of each finding (same order as findings)
    try:
        saved = save_scan(request.filename, findings)
        scan_id = saved["scan_id"]
        db_ids = saved["finding_ids"]
    except httpx.HTTPError as error:
        warnings.append("Dashboard did not save the scan: " + str(error))

    # ----- Step 3 + 4: Analysis, then save each explanation -----
    analyses = []
    try:
        analyses = analyze(findings)
    except httpx.HTTPError as error:
        warnings.append("Analysis failed: " + str(error))
    if db_ids and analyses:
        for db_id, analysis in zip(db_ids, analyses):   # zip pairs the 1st id with the 1st analysis, etc.
            try:
                save_analysis(db_id, analysis)
            except httpx.HTTPError as error:
                warnings.append("Dashboard did not save an analysis: " + str(error))

    # ----- Step 5 + 6: Remediation, then save each status -----
    remediation = None
    try:
        remediation = remediate(request.code, request.language, findings)
    except httpx.HTTPError as error:
        warnings.append("Remediation failed: " + str(error))
    if db_ids and remediation:
        for db_id, result in zip(db_ids, remediation["results"]):
            try:
                save_status(db_id, result["status"])
            except httpx.HTTPError as error:
                warnings.append("Dashboard did not save a status: " + str(error))

    # ----- The final answer -----
    return {
        "scan_id": scan_id,
        "dashboard_url": (DASHBOARD_URL + "/scans/" + str(scan_id)) if scan_id else None,
        "findings": findings,
        "analyses": analyses,
        "remediation": remediation,
        "warnings": warnings,
    }


# ---------- Run the server ----------
if __name__ == "__main__":                  # true only when we run "python main.py"
    uvicorn.run(app, host="127.0.0.1", port=8004)
