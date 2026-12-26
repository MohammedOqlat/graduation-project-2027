# dashboard/main.py
# ------------------------------------------------------------
# SCANIX - Part 4 (Dashboard + Database) - the WEB PAGE file.
#
# What this file does:
#   - Starts a FastAPI web server on port 8002.
#   - Page "/"            shows the LATEST scan from the database.
#   - Page "/scans/<id>"  shows one specific scan.
#   - Page "/history"     lists all scans, with a link to each one.
#   - Each page shows: the security score, the count per severity,
#     and a table of the findings.
#   - The original code and the fixed code side by side, with a "Copy fixed code" button.
#   - Under each finding: its impact, explanation and recommendation.
#   - 4 "doors" (API) so the other parts can SEND data to the dashboard:
#       POST  /api/scans                 save a new scan and its findings
#       POST  /api/analysis              save the explanation of one finding
#       PATCH /api/findings/{id}/status  change the status of one finding
#       PATCH /api/scans/{id}/fix        save the fixed code and the new score
#
# If the database is empty, the home page shows "No scans yet".
#
# How to run (from inside the dashboard folder):
#       python main.py
# Then open:  http://127.0.0.1:8002
# ------------------------------------------------------------

import html                                   # html.escape() makes text safe to show in a web page
import sqlite3                                # we catch its error when a finding id does not exist
from typing import List, Optional             # type names for the lists and the optional fields

import uvicorn                                # the server that runs FastAPI
from fastapi import FastAPI, HTTPException    # the FastAPI framework, and the error we send back
from fastapi.responses import HTMLResponse    # lets a route return an HTML page
from pydantic import BaseModel, Field         # describes the JSON (Field adds limits to a number)

from database import (                        # our own functions from database.py
    count_by_severity,
    create_tables,
    get_all_scans,
    get_latest_scan_id,
    get_scan,
    save_analysis,
    save_fix,
    save_scan,
    update_status,
)

app = FastAPI(title="SCANIX Dashboard")       # create the application

# ---------- Start-up: prepare the database ----------
create_tables()                               # make sure the 3 tables exist

# ---------- Look of the page (plain CSS, nothing special) ----------
PAGE_STYLE = """
body { font-family: Arial, sans-serif; background: #f3f4f6; margin: 0; padding: 24px; color: #111827; }
h1 { margin-top: 0; }
.score-box { background: white; border-radius: 12px; padding: 20px; text-align: center;
             max-width: 260px; margin-bottom: 20px; box-shadow: 0 1px 4px rgba(0,0,0,.15); }
.score-number { font-size: 64px; font-weight: bold; }
.cards { display: flex; gap: 12px; margin-bottom: 20px; flex-wrap: wrap; }
.card { background: white; border-radius: 12px; padding: 16px 24px; text-align: center;
        min-width: 110px; box-shadow: 0 1px 4px rgba(0,0,0,.15); }
.card-number { font-size: 32px; font-weight: bold; }
table { border-collapse: collapse; width: 100%; background: white; border-radius: 12px; overflow: hidden; }
th, td { padding: 10px 12px; text-align: left; border-bottom: 1px solid #e5e7eb; }
th { background: #1f2937; color: white; }
code { background: #f3f4f6; padding: 2px 6px; border-radius: 4px; }
.analysis td { background: #f9fafb; line-height: 1.5; border-bottom: 3px solid #d1d5db; }
.analysis p { margin: 4px 0; }
a { color: #2563eb; }
.score-change { font-size: 24px; font-weight: bold; margin-top: 8px; }
.code-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(420px, 100%), 1fr)); gap: 16px; }
.code-box { background: white; border-radius: 12px; padding: 16px; min-width: 0;
            box-shadow: 0 1px 4px rgba(0,0,0,.15); }
.code-box h3 { margin-top: 0; }
.code-box pre { background: #f3f4f6; padding: 12px; border-radius: 8px; overflow: auto; max-height: 480px; }
button { background: #2563eb; color: white; border: 0; border-radius: 8px; padding: 10px 16px; cursor: pointer; }
"""

# The script of the "Copy fixed code" button. It runs in the browser.
# textContent gives back the real code (< stays <), not the escaped HTML.
COPY_SCRIPT = """
<script>
function copyFixedCode(button) {
    var code = document.getElementById("fixed-code").textContent;   // the text of the right box
    navigator.clipboard.writeText(code)                             // put it in the clipboard
        .then(function () { button.textContent = "Copied"; })       // it worked
        .catch(function () { button.textContent = "Copy failed, select the code by hand"; });
}
</script>
"""

# Colour for each severity (used in the cards and in the table).
SEVERITY_COLORS = {
    "Critical": "#b91c1c",   # dark red
    "High": "#ea580c",       # orange
    "Medium": "#ca8a04",     # yellow
    "Low": "#2563eb",        # blue
}


def safe(value):
    """Make any value safe to put inside HTML.

    The code snippets contain characters like < and > (for example <h1>).
    Without escaping, the browser would RUN them as HTML. A security tool
    must never have that bug (it would be XSS), so we escape everything.
    """
    return html.escape(str(value))            # "<h1>" becomes "&lt;h1&gt;"


def score_color(score):
    """Green when the score is good, orange when it is medium, red when it is bad."""
    if score >= 80:
        return "#15803d"                      # green
    if score >= 50:
        return "#ea580c"                      # orange
    return "#b91c1c"                          # red


def analysis_row(finding):
    """Return the extra table row that goes under one finding, with its analysis."""
    impact = finding["impact"]                      # None when there is no analysis yet
    explanation = finding["explanation"]            # why the code is dangerous
    recommendation = finding["recommendation"]      # how to fix it

    if impact or explanation or recommendation:     # at least one of the 3 texts exists
        content = (                                 # "or '-'" shows a dash for a missing text
            f"<p><b>Impact:</b> {safe(impact or '-')}</p>"                  # safe() blocks XSS
            f"<p><b>Explanation:</b> {safe(explanation or '-')}</p>"        # same protection
            f"<p><b>Recommendation:</b> {safe(recommendation or '-')}</p>"  # same protection
        )
    else:                                           # Analysis did not send anything for this finding
        content = "<p><i>No analysis yet.</i></p>"  # say it clearly instead of showing "None"

    # colspan="7" makes one wide cell that covers all 7 columns of the table
    return f'<tr class="analysis"><td colspan="7">{content}</td></tr>'


def code_section(scan):
    """Return the two boxes: "Original code" on the left, "Fixed code" on the right."""
    if scan["code"] is None:                        # an old scan, or the code was not sent
        return "<h2>Code</h2><p>The code of this scan was not saved. Scan the file again to see it here.</p>"

    # The "\n" after <pre> matters: the browser removes the FIRST new line inside <pre>,
    # so without ours, code that starts with an empty line would lose it.
    original = f"<pre>\n{safe(scan['code'])}</pre>"  # safe() blocks XSS

    if scan["fixed_code"] is None:                  # Remediation did not send a fix yet
        fixed = "<p>No fixed code for this scan yet.</p>"
    else:
        fixed = (
            f'<pre id="fixed-code">\n{safe(scan["fixed_code"])}</pre>'     # safe() here too
            '<button type="button" onclick="copyFixedCode(this)">Copy fixed code</button>'
        )

    return (
        "<h2>Code</h2>"
        '<div class="code-grid">'                   # the two boxes sit next to each other
        f'<div class="code-box"><h3>Original code</h3>{original}</div>'
        f'<div class="code-box"><h3>Fixed code</h3>{fixed}</div>'
        "</div>"
    )


def score_change(scan):
    """Return the line "Score: 5 -> 100", or nothing when there is no new score."""
    if scan["score_after"] is None:                 # no fix yet (0 is a real score, None is not)
        return ""
    before = scan["score"]                          # score of the original code
    after = scan["score_after"]                     # score of the fixed code
    return (
        '<div class="score-change">Score: '
        f'<span style="color:{score_color(before)}">{safe(before)}</span> -&gt; '  # -&gt; shows as ->
        f'<span style="color:{score_color(after)}">{safe(after)}</span></div>'
    )


def build_page(scan):
    """Take one scan dictionary (from get_scan) and return the full HTML page as text."""
    counts = count_by_severity(scan["findings"])   # e.g. {"Critical": 1, "High": 2, ...}

    # --- the 4 small cards (one per severity) ---
    cards_html = ""                                # we build the text piece by piece
    for severity, number in counts.items():        # loop over Critical, High, Medium, Low
        color = SEVERITY_COLORS[severity]
        cards_html += (
            f'<div class="card">'
            f'<div class="card-number" style="color:{color}">{number}</div>'
            f'<div>{severity}</div>'
            f'</div>'
        )

    # --- the table rows (one per finding) ---
    rows_html = ""
    for finding in scan["findings"]:
        color = SEVERITY_COLORS.get(finding["severity"], "#111827")
        rows_html += (
            f'<tr>'
            f'<td>{safe(finding["id"])}</td>'
            f'<td>{safe(finding["type"])}</td>'
            f'<td>{safe(finding["cwe"])}</td>'
            f'<td>{safe(finding["line"])}</td>'
            f'<td style="color:{color}; font-weight:bold">{safe(finding["severity"])}</td>'
            f'<td><code>{safe(finding["code_snippet"])}</code></td>'
            f'<td>{safe(finding["status"])}</td>'
            f'</tr>'
        )
        rows_html += analysis_row(finding)         # the analysis goes right under its finding

    # --- if there are no findings, show a friendly row ---
    if rows_html == "":
        rows_html = '<tr><td colspan="7">No vulnerabilities found.</td></tr>'

    # --- put everything together in one page ---
    return (
        "<!DOCTYPE html><html><head><meta charset='utf-8'>"
        "<title>SCANIX Dashboard</title>"
        f"<style>{PAGE_STYLE}</style></head><body>"
        "<h1>SCANIX Dashboard</h1>"
        '<p><a href="/history">Scan history</a></p>'   # link to the list of all scans
        f"<p>File: <b>{safe(scan['filename'])}</b> &nbsp;|&nbsp; "
        f"Scanned at: {safe(scan['scanned_at'])} &nbsp;|&nbsp; Scan #{safe(scan['id'])}</p>"
        '<div class="score-box">'
        "<div>Security Score</div>"
        f'<div class="score-number" style="color:{score_color(scan["score"])}">{safe(scan["score"])}</div>'
        "<div>out of 100</div>"
        f"{score_change(scan)}</div>"              # "Score: 5 -> 100" under the big number
        f'<div class="cards">{cards_html}</div>'
        "<h2>Findings</h2>"
        "<table><tr><th>ID</th><th>Type</th><th>CWE</th><th>Line</th>"
        "<th>Severity</th><th>Code</th><th>Status</th></tr>"
        f"{rows_html}</table>"
        f"{code_section(scan)}"                    # original code and fixed code
        f"{COPY_SCRIPT}"                           # makes the copy button work
        "</body></html>"
    )


def build_history_page(scans):
    """Take the list of scans (from get_all_scans) and return the history page as text."""
    rows_html = ""                                    # one table row per scan
    for scan in scans:                                # the list is already newest first
        color = score_color(scan["score"])            # green, orange or red
        rows_html += (
            f'<tr>'
            f'<td><a href="/scans/{safe(scan["id"])}">Scan #{safe(scan["id"])}</a></td>'  # opens that scan
            f'<td>{safe(scan["filename"])}</td>'      # safe() because the user chooses the file name
            f'<td>{safe(scan["scanned_at"])}</td>'    # date and time
            f'<td>{safe(scan["finding_count"])}</td>'  # how many vulnerabilities
            f'<td style="color:{color}; font-weight:bold">{safe(scan["score"])}</td>'
            f'</tr>'
        )

    if rows_html == "":                               # the database has no scans
        rows_html = '<tr><td colspan="5">No scans yet.</td></tr>'   # one wide cell

    return (
        "<!DOCTYPE html><html><head><meta charset='utf-8'>"   # start of the page
        "<title>SCANIX Scan history</title>"                  # the text on the browser tab
        f"<style>{PAGE_STYLE}</style></head><body>"           # same look as the other pages
        "<h1>Scan history</h1>"                               # the title
        '<p><a href="/">Back to the latest scan</a></p>'      # link to the home page
        "<table><tr><th>Scan</th><th>File</th><th>Scanned at</th>"  # column names
        "<th>Findings</th><th>Score</th></tr>"
        f"{rows_html}</table>"                                # the rows we built above
        "</body></html>"                                      # end of the page
    )


# ---------- Routes (the web addresses of our server) ----------
@app.get("/", response_class=HTMLResponse)    # GET http://127.0.0.1:8002/
def home():
    """Show the latest scan."""
    latest_id = get_latest_scan_id()          # the newest scan id, or None if there are no scans
    if latest_id is None:                     # the database is empty
        return (                              # a small friendly page instead of a crash
            "<!DOCTYPE html><html><head><meta charset='utf-8'>"     # start of the page
            "<title>SCANIX Dashboard</title>"                       # the text on the browser tab
            f"<style>{PAGE_STYLE}</style></head><body>"             # same look as the other pages
            "<h1>SCANIX Dashboard</h1>"                             # the title
            "<p>No scans yet. Send some code to the gateway first.</p>"  # what to do next
            '<p><a href="/history">Scan history</a></p>'            # link to the history page
            "</body></html>"                                        # end of the page
        )
    return build_page(get_scan(latest_id))    # read the newest scan and turn it into HTML


@app.get("/scans/{scan_id}", response_class=HTMLResponse)   # GET /scans/1, /scans/2 ...
def show_scan(scan_id: int):                  # FastAPI converts the number in the address to int
    """Show one specific scan."""
    scan = get_scan(scan_id)
    if scan is None:                          # no scan with this number
        return HTMLResponse("<h1>Scan not found</h1>", status_code=404)
    return build_page(scan)


@app.get("/history", response_class=HTMLResponse)   # GET http://127.0.0.1:8002/history
def history():
    """Show the list of all scans."""
    return build_history_page(get_all_scans())     # read the list and turn it into HTML


# ---------- The 4 doors (API) used by the other parts ----------
# A door receives JSON, saves it in the database, and answers with JSON.

# The statuses we accept. "Open" is the first status; Remediation sets the other two.
ALLOWED_STATUSES = ["Open", "Fixed", "Still Vulnerable"]


class FindingIn(BaseModel):
    """One finding, exactly like Detection gives it. Extra keys (id, language) are ignored."""
    type: str                                # e.g. SQL Injection
    severity: str                            # Critical / High / Medium / Low
    cwe: Optional[str] = None                # e.g. CWE-89
    line: Optional[int] = None               # line number in the scanned code
    code_snippet: Optional[str] = None       # the vulnerable line


class ScanIn(BaseModel):
    """The JSON body of POST /api/scans."""
    filename: str                            # name of the scanned file
    findings: List[FindingIn]                # the list of findings (can be empty)
    code: Optional[str] = None               # the original code (optional)


class AnalysisIn(BaseModel):
    """The JSON body of POST /api/analysis."""
    finding_id: int                          # the id in OUR database (not "V001")
    impact: str = ""
    explanation: str = ""
    recommendation: str = ""


class StatusIn(BaseModel):
    """The JSON body of PATCH /api/findings/{id}/status."""
    status: str                              # one of ALLOWED_STATUSES


class FixIn(BaseModel):
    """The JSON body of PATCH /api/scans/{id}/fix."""
    fixed_code: str                          # the code after Remediation fixed it
    score_after: int = Field(ge=0, le=100)   # new score: ge = at least 0, le = at most 100


@app.post("/api/scans")                      # POST http://127.0.0.1:8002/api/scans
def api_save_scan(body: ScanIn):
    """Door 1: save a new scan with its findings."""
    findings = [finding.model_dump() for finding in body.findings]   # pydantic objects -> plain dictionaries
    scan_id = save_scan(body.filename, findings, body.code)          # save (the score is calculated inside)
    scan = get_scan(scan_id)                                         # read it back to get score and ids
    return {
        "scan_id": scan_id,
        "score": scan["score"],
        # The database ids of the findings, in the SAME order we received them.
        # The gateway uses them to attach the analysis and the status to the right finding.
        "finding_ids": [finding["id"] for finding in scan["findings"]],
    }


@app.post("/api/analysis")                   # POST http://127.0.0.1:8002/api/analysis
def api_save_analysis(body: AnalysisIn):
    """Door 2: save the explanation of ONE finding."""
    try:
        save_analysis(body.finding_id, body.impact, body.explanation, body.recommendation)
    except sqlite3.IntegrityError:           # the foreign key refused it: no finding has this id
        raise HTTPException(status_code=404, detail="Finding not found")
    return {"saved": True}


@app.patch("/api/findings/{finding_id}/status")   # PATCH http://127.0.0.1:8002/api/findings/5/status
def api_update_status(finding_id: int, body: StatusIn):
    """Door 3: change the status of ONE finding."""
    if body.status not in ALLOWED_STATUSES:  # refuse any other text
        raise HTTPException(status_code=422, detail="Status must be one of: " + ", ".join(ALLOWED_STATUSES))
    if not update_status(finding_id, body.status):   # False = no finding has this id
        raise HTTPException(status_code=404, detail="Finding not found")
    return {"updated": True, "finding_id": finding_id, "status": body.status}


@app.patch("/api/scans/{scan_id}/fix")       # PATCH http://127.0.0.1:8002/api/scans/1/fix
def api_save_fix(scan_id: int, body: FixIn):
    """Door 4: save the fixed code and the new score of ONE scan."""
    if not save_fix(scan_id, body.fixed_code, body.score_after):   # False = no scan has this id
        raise HTTPException(status_code=404, detail="Scan not found")
    return {"updated": True, "scan_id": scan_id}


# ---------- Run the server ----------
if __name__ == "__main__":                    # true only when we run "python main.py"
    uvicorn.run(app, host="127.0.0.1", port=8002)   # start the server on port 8002
