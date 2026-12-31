# dashboard/main.py
# ------------------------------------------------------------
# SCANIX - Part 4 (Dashboard + Database) - the WEB PAGE file.
#
# What this file does:
#   - Starts a FastAPI web server on port 8002.
#   - Page "/scan"        the MAIN SCREEN: paste code or upload a .py file and scan it ("/" jumps here).
#   - POST "/scan"        sends the form to the Gateway (port 8004), then opens the result.
#   - Page "/latest"      shows the LATEST scan from the database.
#   - Page "/scans/<id>"  shows one specific scan.
#   - Page "/history"     lists all scans, with a link to each one.
#   - Every page has the top menu (Scan / Latest / History). Unknown addresses get a friendly 404 page.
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
# If the database is empty, the pages "/" and "/latest" show "No scans yet".
#
# How to run (from inside the dashboard folder):
#       python main.py
# Then open:  http://127.0.0.1:8002
# ------------------------------------------------------------

import html                                   # html.escape() makes text safe to show in a web page
import os                                     # to read the Gateway address from an environment variable
import sqlite3                                # we catch its error when a finding id does not exist
from typing import List, Optional             # type names for the lists and the optional fields

import httpx                                  # to send the code to the Gateway
import uvicorn                                # the server that runs FastAPI
from fastapi import FastAPI, File, Form, HTTPException, UploadFile   # File/Form/UploadFile read the form
from fastapi.exception_handlers import http_exception_handler        # FastAPI's normal JSON error answer
from fastapi.responses import HTMLResponse, RedirectResponse         # return a page, or jump to a page
from starlette.exceptions import HTTPException as StarletteHTTPException   # also covers unknown addresses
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

# The address of the Gateway (can be changed with an environment variable)
GATEWAY_URL = os.environ.get("GATEWAY_URL", "http://127.0.0.1:8004")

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
/* main screen: code editor on the left, options and the Scan button on the right */
.scan-form { display: grid; grid-template-columns: minmax(0, 1fr) 300px; gap: 20px; max-width: 1200px;
             background: white; border-radius: 12px; padding: 20px; box-shadow: 0 1px 4px rgba(0,0,0,.15); }
.scan-form label { display: block; font-weight: bold; margin-bottom: 8px; }
.scan-editor, .scan-side { display: flex; flex-direction: column; min-width: 0; }
.scan-form textarea { flex: 1; width: 100%; box-sizing: border-box; min-height: max(320px, calc(100vh - 290px));
                      resize: vertical; padding: 14px; border: 0; border-radius: 8px; background: #1f2937;
                      color: #f9fafb; font: 14px/1.6 Consolas, Menlo, monospace; tab-size: 4; }
.scan-form input { width: 100%; box-sizing: border-box; margin-bottom: 20px; border-radius: 8px; font: inherit; }
.scan-form input[type=file] { padding: 18px 12px; border: 2px dashed #9ca3af; background: #f9fafb;
                              font-size: 13px; cursor: pointer; }
.scan-form input[type=file]::file-selector-button { display: block; margin-bottom: 8px; padding: 8px 14px;
    border: 1px solid #d1d5db; border-radius: 6px; background: white; cursor: pointer; }
.scan-form input[type=text] { padding: 10px; border: 1px solid #d1d5db; }
.scan-form button { font-size: 17px; font-weight: bold; padding: 14px; }
.scan-form button:hover { background: #1d4ed8; }
.scan-form :focus-visible { outline: 3px solid #93c5fd; outline-offset: 2px; }
@media (max-width: 760px) {
    .scan-form { grid-template-columns: minmax(0, 1fr); }
    .scan-form textarea { min-height: 300px; }
}
.message { max-width: 1208px; border-radius: 8px; padding: 12px 16px; margin-bottom: 16px; }
.message.error { background: #fee2e2; color: #991b1b; }
.message.good { background: #dcfce7; color: #166534; }
.menu { display: flex; gap: 8px; margin-bottom: 20px; flex-wrap: wrap; }
.menu a { padding: 8px 18px; border-radius: 8px; background: white; text-decoration: none;
          box-shadow: 0 1px 4px rgba(0,0,0,.15); }
.menu a.active { background: #2563eb; color: white; }
.badge { display: inline-block; padding: 3px 10px; border-radius: 999px; font-size: 13px;
         font-weight: bold; white-space: nowrap; }
.sev-critical { background: #fee2e2; color: #991b1b; }
.sev-high { background: #ffedd5; color: #9a3412; }
.sev-medium { background: #fef9c3; color: #854d0e; }
.sev-low { background: #dbeafe; color: #1e40af; }
.status-fixed { background: #dcfce7; color: #166534; }
.status-still { background: #fee2e2; color: #991b1b; }
.status-open { background: #e5e7eb; color: #374151; }
.empty { background: white; border-radius: 12px; padding: 32px; text-align: center; max-width: 900px;
         box-shadow: 0 1px 4px rgba(0,0,0,.15); }
.button-link { display: inline-block; background: #2563eb; color: white; border-radius: 8px;
               padding: 10px 16px; text-decoration: none; }
.table-wrap { overflow-x: auto; }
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


# The CSS class (colour) of each badge
SEVERITY_CLASSES = {"Critical": "sev-critical", "High": "sev-high", "Medium": "sev-medium", "Low": "sev-low"}
STATUS_CLASSES = {"Fixed": "status-fixed", "Still Vulnerable": "status-still", "Open": "status-open"}


def badge(text, classes):
    """Return a small coloured label. An unknown text gets the grey colour."""
    return f'<span class="badge {classes.get(text, "status-open")}">{safe(text)}</span>'


def page_html(tab_title, body, active=""):
    """Return a full page: the same head, title and top menu around the body of each page."""
    links = ""
    for address, name in [("/", "Scan"), ("/latest", "Latest"), ("/history", "History")]:
        # the link of the page we are on is highlighted
        mark = ' class="active" aria-current="page"' if name == active else ""
        links += f'<a href="{address}"{mark}>{name}</a>'

    return (
        "<!DOCTYPE html><html><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width, initial-scale=1'>"
        f"<title>{safe(tab_title)}</title>"
        f"<style>{PAGE_STYLE}</style></head><body>"
        "<h1>SCANIX Dashboard</h1>"
        f'<nav class="menu">{links}</nav>'
        f"{body}"
        "</body></html>"
    )


def empty_box(title, text):
    """Return the box we show when there is nothing to list, with a button to the scan form."""
    return (
        f'<div class="empty"><h2>{safe(title)}</h2><p>{safe(text)}</p>'
        '<a class="button-link" href="/">Scan code</a></div>'
    )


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
        return "<h2>Code</h2><p>The code of this scan was not saved.</p>"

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


def build_page(scan, active=""):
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
        rows_html += (
            f'<tr>'
            f'<td>{safe(finding["id"])}</td>'
            f'<td>{safe(finding["type"])}</td>'
            f'<td>{safe(finding["cwe"])}</td>'
            f'<td>{safe(finding["line"])}</td>'
            f'<td>{badge(finding["severity"], SEVERITY_CLASSES)}</td>'
            f'<td><code>{safe(finding["code_snippet"])}</code></td>'
            f'<td>{badge(finding["status"], STATUS_CLASSES)}</td>'
            f'</tr>'
        )
        rows_html += analysis_row(finding)         # the analysis goes right under its finding

    # --- if there are no findings, show a friendly row ---
    if rows_html == "":
        rows_html = '<tr><td colspan="7">No vulnerabilities found. This code passed our checks.</td></tr>'

    # --- put everything together in one page ---
    body = (
        f"<p>File: <b>{safe(scan['filename'])}</b> &nbsp;|&nbsp; "
        f"Scanned at: {safe(scan['scanned_at'])} &nbsp;|&nbsp; Scan #{safe(scan['id'])}</p>"
        '<div class="score-box">'
        "<div>Security Score</div>"
        f'<div class="score-number" style="color:{score_color(scan["score"])}">{safe(scan["score"])}</div>'
        "<div>out of 100</div>"
        f"{score_change(scan)}</div>"              # "Score: 5 -> 100" under the big number
        f'<div class="cards">{cards_html}</div>'
        "<h2>Findings</h2>"
        '<div class="table-wrap"><table><tr><th>ID</th><th>Type</th><th>CWE</th><th>Line</th>'
        "<th>Severity</th><th>Code</th><th>Status</th></tr>"
        f"{rows_html}</table></div>"
        f"{code_section(scan)}"                    # original code and fixed code
        f"{COPY_SCRIPT}"                           # makes the copy button work
    )
    return page_html("SCANIX - Scan result", body, active)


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
        body = "<h2>Scan history</h2>" + empty_box("No scans yet.", "Your scans will be listed here.")
    else:
        body = (
            "<h2>Scan history</h2>"
            '<div class="table-wrap"><table><tr><th>Scan</th><th>File</th><th>Scanned at</th>'  # column names
            "<th>Findings</th><th>Score</th></tr>"
            f"{rows_html}</table></div>"              # the rows we built above
        )
    return page_html("SCANIX - Scan history", body, "History")


def build_home_page(message="", kind="error", code="", filename=""):
    """Return the main screen. message is shown above the form; code and filename stay in the boxes."""
    message_html = ""
    if message:                                               # nothing to show on a normal visit
        message_html = f'<div class="message {kind}" role="alert">{safe(message)}</div>'

    if get_latest_scan_id() is None:                          # the database is empty
        latest_html = "<p>No scans yet. Paste some code above and press Scan code.</p>"
    else:
        latest_html = '<p><a href="/latest">See the latest scan</a></p>'

    body = (
        "<h2>Scan code</h2>"
        f"{message_html}"
        # enctype="multipart/form-data" is needed, or the browser does not send the file
        '<form class="scan-form" method="post" action="/scan" enctype="multipart/form-data">'
        '<div class="scan-editor">'                        # left side: the code
        '<label for="code">Paste your Python code</label>'
        # The "\n" after the tag keeps an empty first line of the code; safe() blocks XSS
        f'<textarea id="code" name="code" rows="14" spellcheck="false">\n{safe(code)}</textarea>'
        '</div>'
        '<div class="scan-side">'                          # right side: file, name, button
        '<label for="code_file">Or upload a .py file (it is used instead of the text box)</label>'
        '<input type="file" id="code_file" name="code_file" accept=".py">'
        '<label for="filename">File name (optional)</label>'
        f'<input type="text" id="filename" name="filename" value="{safe(filename)}" placeholder="app.py">'
        '<button type="submit">Scan code</button>'
        '</div>'
        "</form>"
        f"{latest_html}"
    )
    return page_html("SCANIX - Scan code", body, "Scan")


def gateway_error(response):
    """Take the error answer of the Gateway and return a message a person can read."""
    try:
        return str(response.json()["detail"])                 # FastAPI puts the message in "detail"
    except (ValueError, KeyError, TypeError):                  # the answer was not in the shape we expect
        return f"The Gateway returned an error (status {response.status_code})."


# ---------- Routes (the web addresses of our server) ----------
@app.get("/")                                 # the bare address jumps to /scan
def root():
    return RedirectResponse("/scan")


@app.get("/scan", response_class=HTMLResponse)   # GET http://scanix.localhost/scan
def home():
    """The main screen with the "Scan code" form."""
    return build_home_page()


# A normal "def" (not "async def") on purpose: while we wait here for the Gateway,
# the Gateway calls OUR doors (/api/...) to save the scan, so the server must stay free.
@app.post("/scan", response_class=HTMLResponse)
def scan_code(
    code: str = Form(""),                          # the text box
    filename: str = Form(""),                      # the file name box
    code_file: Optional[UploadFile] = File(None),  # the uploaded file (if any)
):
    """Send the code to the Gateway, then show the result."""
    code = code.replace("\r\n", "\n")               # browsers send Windows line endings from a text box
    filename = filename.strip()

    if code_file is not None and code_file.filename:      # a file was chosen: it wins over the text box
        if not code_file.filename.lower().endswith(".py"):
            return build_home_page("Please choose a .py file.", code=code, filename=filename)
        try:
            code = code_file.file.read().decode("utf-8-sig")   # bytes -> text (also removes the BOM)
        except UnicodeDecodeError:
            return build_home_page("This file is not UTF-8 text, so it cannot be read.", filename=filename)
        filename = filename or code_file.filename              # keep the typed name, or use the file's name

    filename = filename or "pasted_code.py"                    # nothing typed and no file

    try:
        response = httpx.post(                                 # sent from the SERVER, not from the browser
            GATEWAY_URL + "/scan",
            json={"code": code, "filename": filename},
            timeout=180,                                       # analysis and fixing can take a while
        )
    except httpx.HTTPError:                                    # not running, or too slow
        return build_home_page("Cannot reach the Gateway (port 8004). Check that it is running.",
                               code=code, filename=filename)

    if response.status_code != 200:                            # empty code, syntax error, ...
        return build_home_page(gateway_error(response), code=code, filename=filename)

    result = response.json()
    if result["scan_id"] is not None:                          # saved: open its page
        return RedirectResponse(f"/scans/{int(result['scan_id'])}", status_code=303)   # 303 = now GET it
    if not result["findings"]:                                 # clean code is not saved by the Gateway
        return build_home_page("No vulnerabilities found", "good", code=code, filename=filename)
    # Problems were found, but the scan was not saved: tell the user why
    return build_home_page(" ".join(result["warnings"]), code=code, filename=filename)


@app.get("/latest", response_class=HTMLResponse)
def latest():
    """Show the latest scan."""
    latest_id = get_latest_scan_id()          # the newest scan id, or None if there are no scans
    if latest_id is None:                     # the database is empty
        body = empty_box("No scans yet", "Scan some code and the result will appear here.")
        return page_html("SCANIX - Latest scan", body, "Latest")
    return build_page(get_scan(latest_id), "Latest")   # read the newest scan and turn it into HTML


# ":int" means only numbers match this address, so /scans/abc is an unknown address (404)
@app.get("/scans/{scan_id:int}", response_class=HTMLResponse)   # GET /scans/1, /scans/2 ...
def show_scan(scan_id: int):
    """Show one specific scan."""
    scan = get_scan(scan_id)
    if scan is None:                          # no scan with this number
        raise HTTPException(status_code=404, detail="Scan not found")   # handled below
    return build_page(scan)


@app.exception_handler(StarletteHTTPException)     # runs for every HTTP error
async def friendly_errors(request, error):
    """Show a friendly page for 404. The API doors and other errors keep the normal JSON answer."""
    if error.status_code != 404 or request.url.path.startswith("/api/"):
        return await http_exception_handler(request, error)
    title = "Scan not found" if error.detail == "Scan not found" else "Page not found"
    body = empty_box(title, "We could not find what you asked for. Check the address or start a new scan.")
    return HTMLResponse(page_html("SCANIX - " + title, body), status_code=404)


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
