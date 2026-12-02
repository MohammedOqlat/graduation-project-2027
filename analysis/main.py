# main.py
from fastapi import FastAPI, HTTPException
from analyzer import analyze_finding

app = FastAPI()


@app.post("/analyze")
def analyze(finding: dict):
    # A finding must at least have an id and a type
    if "id" not in finding or "type" not in finding:
        raise HTTPException(
            status_code=422,
            detail="Finding must contain 'id' and 'type'",
        )
    return analyze_finding(finding)


@app.post("/analyze-batch")
def analyze_batch(findings: list[dict]):
    # One analysis per finding, in the same order as the input list.
    results = []
    for finding in findings:
        if "id" not in finding or "type" not in finding:
            # A bad item gets an error entry in its place, so the other
            # findings are still analyzed and the order does not change.
            results.append(
                {
                    "id": finding.get("id"),
                    "error": "Finding must contain 'id' and 'type'",
                }
            )
        else:
            results.append(analyze_finding(finding))
    return results
