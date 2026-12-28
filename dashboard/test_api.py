# dashboard/test_api.py
# ------------------------------------------------------------
# PyTest tests for the 4 doors (API) in main.py, and for update_status in database.py.
# Run them (from inside the dashboard folder) with:
#       pytest
# ------------------------------------------------------------

import pytest                                  # the testing library
import httpx
from fastapi.testclient import TestClient      # calls our doors without starting a real server

import database                                # our database.py
from fake_data import FAKE_FINDINGS            # the fake findings
from main import app                           # our FastAPI application

client = TestClient(app)                       # the "fake browser" that sends the requests


@pytest.fixture(autouse=True)                  # runs automatically before EVERY test
def use_temp_database(tmp_path, monkeypatch):
    # Point the database to a temporary file, so the tests never touch the real scanix.db.
    monkeypatch.setattr(database, "DB_PATH", str(tmp_path / "test.db"))
    database.create_tables()                   # create fresh empty tables for this test


def post_scan():
    # Small helper: send a scan with the fake findings and return the JSON answer.
    return client.post("/api/scans", json={"filename": "login.py", "findings": FAKE_FINDINGS}).json()


# ---------- update_status (database.py) ----------
def test_update_status_changes_the_status():
    scan_id = database.save_scan("a.py", FAKE_FINDINGS)
    finding_id = database.get_scan(scan_id)["findings"][0]["id"]

    assert database.update_status(finding_id, "Fixed") is True          # it found the finding
    assert database.get_scan(scan_id)["findings"][0]["status"] == "Fixed"


def test_update_status_for_a_finding_that_does_not_exist():
    assert database.update_status(999, "Fixed") is False                # nothing changed


# ---------- Door 1: POST /api/scans ----------
def test_save_scan_door():
    answer = post_scan()
    assert answer["score"] == 55                                        # same score as the database test
    assert len(answer["finding_ids"]) == 3                              # one id per finding
    scan = database.get_scan(answer["scan_id"])
    assert [f["id"] for f in scan["findings"]] == answer["finding_ids"] # same ids, same order


def test_save_scan_door_with_no_findings():
    answer = client.post("/api/scans", json={"filename": "safe.py", "findings": []}).json()
    assert answer["score"] == 100
    assert answer["finding_ids"] == []


def test_save_scan_door_rejects_a_bad_body():
    response = client.post("/api/scans", json={"filename": "a.py"})     # "findings" is missing
    assert response.status_code == 422


# ---------- Door 2: POST /api/analysis ----------
def test_save_analysis_door():
    finding_id = post_scan()["finding_ids"][0]
    response = client.post("/api/analysis", json={
        "finding_id": finding_id, "impact": "i", "explanation": "e", "recommendation": "r",
    })
    assert response.status_code == 200
    conn = database.get_connection()
    row = conn.execute("SELECT * FROM analysis WHERE finding_id = ?", (finding_id,)).fetchone()
    conn.close()
    assert row["impact"] == "i" and row["recommendation"] == "r"


def test_save_analysis_door_for_a_finding_that_does_not_exist():
    response = client.post("/api/analysis", json={"finding_id": 999, "impact": "x"})
    assert response.status_code == 404


# ---------- Door 3: PATCH /api/findings/{id}/status ----------
def test_update_status_door():
    scan = post_scan()
    finding_id = scan["finding_ids"][1]
    response = client.patch("/api/findings/" + str(finding_id) + "/status", json={"status": "Fixed"})
    assert response.status_code == 200
    assert database.get_scan(scan["scan_id"])["findings"][1]["status"] == "Fixed"


def test_update_status_door_rejects_a_strange_status():
    finding_id = post_scan()["finding_ids"][0]
    response = client.patch("/api/findings/" + str(finding_id) + "/status", json={"status": "Banana"})
    assert response.status_code == 422


def test_update_status_door_for_a_finding_that_does_not_exist():
    response = client.patch("/api/findings/999/status", json={"status": "Fixed"})
    assert response.status_code == 404


# ---------- The web pages ----------
def test_home_page_with_an_empty_database():
    response = client.get("/")                                   # open the home page
    assert response.status_code == 200                           # it must not crash
    assert "No scans yet" in response.text                       # friendly message
    assert database.get_latest_scan_id() is None                 # no fake scan was created


def test_scan_page_shows_the_analysis_safely():
    scan = post_scan()                                           # save 3 findings
    database.save_analysis(scan["finding_ids"][0],               # analyze only the first one
                           "Key can be stolen", "<script>x</script>", "Use env variables")
    page = client.get("/scans/" + str(scan["scan_id"])).text     # open the scan page

    assert "Key can be stolen" in page                           # impact is shown
    assert "Use env variables" in page                           # recommendation is shown
    assert "&lt;script&gt;" in page                              # the tags were escaped
    assert "<script>x</script>" not in page                      # so the browser cannot run them
    assert page.count("No analysis yet.") == 2                   # the other 2 findings


# ---------- Scan history page ----------
def test_history_page_lists_all_scans_newest_first():
    database.save_scan("first.py", FAKE_FINDINGS)                # scan 1, with 3 findings
    database.save_scan("<b>second.py", [])                       # scan 2, clean, with tags in its name

    scans = database.get_all_scans()                             # read the list
    assert [scan["id"] for scan in scans] == [2, 1]              # newest first
    assert [scan["finding_count"] for scan in scans] == [0, 3]   # the clean scan is kept, with 0

    page = client.get("/history").text                           # open the history page
    assert 'href="/scans/1"' in page                             # link to each scan
    assert "&lt;b&gt;second.py" in page                          # the file name was escaped


def test_history_page_with_no_scans():
    response = client.get("/history")                            # open the page on an empty database
    assert response.status_code == 200                           # it must not crash
    assert "No scans yet." in response.text


def test_home_page_links_to_history():
    assert 'href="/history"' in client.get("/").text             # empty home page
    post_scan()                                                  # save one scan
    assert 'href="/history"' in client.get("/").text             # home page with a scan


# ---------- Original code and fixed code ----------
def test_save_scan_door_stores_the_code():
    body = {"filename": "a.py", "findings": [], "code": "print(1)"}   # send the code too
    scan_id = client.post("/api/scans", json=body).json()["scan_id"]
    assert database.get_scan(scan_id)["code"] == "print(1)"            # it was stored


def test_save_scan_door_works_without_code():
    scan = database.get_scan(post_scan()["scan_id"])                   # the old body, with no "code"
    assert scan["code"] is None                                        # nothing stored, no error
    assert scan["fixed_code"] is None and scan["score_after"] is None  # no fix yet


def test_fix_door_stores_the_fixed_code():
    scan_id = post_scan()["scan_id"]
    body = {"fixed_code": "print(2)", "score_after": 100}
    response = client.patch(f"/api/scans/{scan_id}/fix", json=body)
    assert response.status_code == 200
    scan = database.get_scan(scan_id)
    assert scan["fixed_code"] == "print(2)" and scan["score_after"] == 100
    assert scan["score"] == 55                                         # the old score did not change


def test_fix_door_for_a_scan_that_does_not_exist():
    body = {"fixed_code": "x", "score_after": 100}
    assert client.patch("/api/scans/999/fix", json=body).status_code == 404


def test_fix_door_rejects_a_wrong_score():
    scan_id = post_scan()["scan_id"]
    body = {"fixed_code": "x", "score_after": 500}                     # more than 100
    assert client.patch(f"/api/scans/{scan_id}/fix", json=body).status_code == 422


def test_old_database_gets_the_new_columns():
    conn = database.get_connection()
    conn.execute("DROP TABLE analysis")                # remove the tables made by the fixture
    conn.execute("DROP TABLE findings")
    conn.execute("DROP TABLE scans")
    conn.execute("CREATE TABLE scans (id INTEGER PRIMARY KEY AUTOINCREMENT, "   # the OLD table
                 "filename TEXT NOT NULL, scanned_at TEXT NOT NULL, score INTEGER NOT NULL)")
    conn.execute("INSERT INTO scans (filename, scanned_at, score) VALUES ('old.py', 'x', 90)")
    conn.commit()
    conn.close()

    database.create_tables()                           # must add the 3 columns
    database.create_tables()                           # and be safe to run again

    scan = database.get_scan(1)
    assert scan["filename"] == "old.py"                # the old data is still there
    assert scan["code"] is None and scan["score_after"] is None


# ---------- The scan page: original code and fixed code ----------
def open_scan_page(code=None, fixed_code=None):
    # Small helper: save a scan (and maybe its fix), then return the HTML of its page.
    scan_id = database.save_scan("a.py", FAKE_FINDINGS, code)
    if fixed_code is not None:
        database.save_fix(scan_id, fixed_code, 100)
    return client.get(f"/scans/{scan_id}").text


def test_scan_page_shows_both_codes_and_the_scores():
    page = open_scan_page("old_code()", "new_code()")
    assert "Original code" in page and "old_code()" in page
    assert "Fixed code" in page and "new_code()" in page
    assert ">55</span> -&gt; " in page and ">100</span>" in page    # Score: 55 -> 100
    assert "Copy fixed code</button>" in page


def test_scan_page_escapes_both_codes():
    page = open_scan_page("<script>a</script>", "<script>b</script>")
    assert "&lt;script&gt;a" in page and "&lt;script&gt;b" in page  # shown as text
    assert "<script>a" not in page and "<script>b" not in page      # never run


def test_scan_page_before_the_fix():
    page = open_scan_page("old_code()")
    assert "No fixed code for this scan yet." in page
    assert "Copy fixed code</button>" not in page                   # nothing to copy


def test_scan_page_of_a_scan_without_code():
    assert "was not saved" in open_scan_page()


# ---------- The main screen: the "Scan code" form ----------
def fake_gateway(monkeypatch, status=200, answer=None, sent=None):
    # Replace httpx.post, so the tests do not need a running Gateway.
    def fake_post(url, json, timeout):
        if sent is not None:
            sent.update(json)                        # remember what the Dashboard sent
        return httpx.Response(status, json=answer)
    monkeypatch.setattr(httpx, "post", fake_post)    # pytest puts the real one back afterwards


def submit(data, files=None):
    return client.post("/scan", data=data, files=files, follow_redirects=False)


def test_home_page_has_the_scan_form():
    page = client.get("/").text
    assert 'action="/scan"' in page and 'name="code"' in page and 'type="file"' in page


def test_scan_form_redirects_to_the_result(monkeypatch):
    sent = {}
    fake_gateway(monkeypatch, answer={"scan_id": 7, "findings": [{}], "warnings": []}, sent=sent)
    response = submit({"code": "a = 1\r\nb = 2", "filename": ""})
    assert response.status_code == 303 and response.headers["location"] == "/scans/7"
    assert sent == {"code": "a = 1\nb = 2", "filename": "pasted_code.py"}


def test_scan_form_uses_the_uploaded_file(monkeypatch):
    sent = {}
    fake_gateway(monkeypatch, answer={"scan_id": 1, "findings": [{}], "warnings": []}, sent=sent)
    submit({"code": "ignored"}, files={"code_file": ("shop.py", b"x = 1")})
    assert sent == {"code": "x = 1", "filename": "shop.py"}


def test_scan_form_rejects_a_file_that_is_not_python():
    assert "Please choose a .py file." in submit({}, files={"code_file": ("a.txt", b"x")}).text


def test_scan_form_with_clean_code(monkeypatch):
    fake_gateway(monkeypatch, answer={"scan_id": None, "findings": [], "warnings": []})
    assert "No vulnerabilities found" in submit({"code": "x = 1"}).text


def test_scan_form_shows_the_gateway_error_safely(monkeypatch):
    fake_gateway(monkeypatch, status=422, answer={"detail": "Code is empty"})
    page = submit({"code": "</textarea><script>x</script>"}).text
    assert "Code is empty" in page
    assert "<script>x" not in page                   # the code stays text inside the box


def test_scan_form_when_the_gateway_is_off(monkeypatch):
    def fail(url, json, timeout):
        raise httpx.ConnectError("off")
    monkeypatch.setattr(httpx, "post", fail)
    assert "Cannot reach the Gateway" in submit({"code": "x = 1"}).text


# ---------- Polish: menu, badges, 404 page, empty states ----------
def test_every_page_has_the_menu():
    scan_id = database.save_scan("a.py", FAKE_FINDINGS)
    for address in ["/", "/latest", "/history", f"/scans/{scan_id}", "/nothing"]:
        page = client.get(address).text
        for link in ['href="/"', 'href="/latest"', 'href="/history"']:
            assert link in page, address


def test_scan_page_has_colored_badges():
    scan_id = database.save_scan("a.py", FAKE_FINDINGS)
    ids = [finding["id"] for finding in database.get_scan(scan_id)["findings"]]
    database.update_status(ids[0], "Fixed")
    database.update_status(ids[1], "Still Vulnerable")       # the third one stays "Open"
    page = client.get(f"/scans/{scan_id}").text
    assert 'badge status-fixed">Fixed<' in page
    assert 'badge status-still">Still Vulnerable<' in page
    assert 'badge status-open">Open<' in page
    assert 'badge sev-critical">Critical<' in page


def test_friendly_404_pages():
    for address in ["/scans/999", "/scans/abc", "/nothing"]:
        response = client.get(address)
        assert response.status_code == 404
        assert "not found" in response.text and "<nav" in response.text


def test_api_errors_are_still_json():
    body = {"fixed_code": "x", "score_after": 1}
    response = client.patch("/api/scans/999/fix", json=body)
    assert response.json() == {"detail": "Scan not found"}


def test_empty_pages_link_to_the_scan_form():
    for address in ["/latest", "/history"]:
        assert 'class="button-link" href="/"' in client.get(address).text
