# test_main.py
# Tests for the POST /analyze endpoint.
import pytest
from fastapi.testclient import TestClient

import analyzer
from main import app

client = TestClient(app)


@pytest.fixture
def no_llm(monkeypatch):
    """Make the LLM unavailable so the endpoint uses the backup texts."""
    monkeypatch.setattr(analyzer, "ask_llm", lambda finding: None)


def test_missing_id_returns_422(no_llm):
    response = client.post("/analyze", json={"type": "SQL Injection"})
    assert response.status_code == 422


def test_missing_type_returns_422(no_llm):
    response = client.post("/analyze", json={"id": "V001"})
    assert response.status_code == 422


def test_unsupported_type_returns_error_field(no_llm):
    response = client.post(
        "/analyze", json={"id": "V001", "type": "Buffer Overflow"}
    )
    assert response.status_code == 200
    body = response.json()
    assert body["id"] == "V001"
    assert "error" in body
    assert "impact" not in body


def test_valid_finding_returns_analysis(no_llm):
    response = client.post("/analyze", json={"id": "V007", "type": "XSS"})
    assert response.status_code == 200
    body = response.json()
    assert body["id"] == "V007"
    for field in ("impact", "explanation", "recommendation"):
        assert body[field].strip() != ""


# ---------- POST /analyze-batch ----------


def make_finding(vuln_type, finding_id):
    return {
        "id": finding_id,
        "type": vuln_type,
        "cwe": "CWE-0",
        "language": "python",
        "line": 10,
        "severity": "High",
        "code_snippet": "example",
    }


def test_batch_returns_one_result_per_finding_in_order(no_llm):
    findings = [
        make_finding("XSS", "V003"),
        make_finding("SQL Injection", "V001"),
        make_finding("Hardcoded Secrets", "V002"),
    ]
    response = client.post("/analyze-batch", json=findings)
    assert response.status_code == 200
    body = response.json()
    assert isinstance(body, list)
    assert [item["id"] for item in body] == ["V003", "V001", "V002"]


def test_batch_result_matches_single_analyze(no_llm):
    finding = make_finding("Command Injection", "V010")
    single = client.post("/analyze", json=finding).json()
    batch = client.post("/analyze-batch", json=[finding]).json()
    assert batch == [single]


def test_batch_unsupported_type_gets_error_entry(no_llm):
    findings = [
        make_finding("SQL Injection", "V001"),
        make_finding("Buffer Overflow", "V002"),
        make_finding("XSS", "V003"),
    ]
    body = client.post("/analyze-batch", json=findings).json()
    assert len(body) == 3
    assert "impact" in body[0]
    assert body[1] == {
        "id": "V002",
        "error": "Unsupported vulnerability type: Buffer Overflow",
    }
    assert "impact" in body[2]


def test_batch_item_without_id_gets_error_entry(no_llm):
    findings = [make_finding("XSS", "V001"), {"type": "XSS"}]
    body = client.post("/analyze-batch", json=findings).json()
    assert len(body) == 2
    assert body[0]["id"] == "V001"
    assert "error" in body[1]
    assert body[1]["id"] is None


def test_batch_empty_list_returns_empty_list(no_llm):
    response = client.post("/analyze-batch", json=[])
    assert response.status_code == 200
    assert response.json() == []


def test_batch_body_must_be_a_list(no_llm):
    response = client.post("/analyze-batch", json={"id": "V001", "type": "XSS"})
    assert response.status_code == 422


def test_analyze_still_works_as_before(no_llm):
    response = client.post("/analyze", json={"id": "V001", "type": "XSS"})
    assert response.status_code == 200
    assert response.json()["id"] == "V001"


@pytest.mark.parametrize("vuln_type", ["Weak Cryptography", "Path Traversal"])
def test_analyze_new_types_return_analysis(no_llm, vuln_type):
    response = client.post("/analyze", json=make_finding(vuln_type, "V010"))
    assert response.status_code == 200
    body = response.json()
    assert body["id"] == "V010"
    assert "error" not in body
    for field in ("impact", "explanation", "recommendation"):
        assert body[field].strip() != ""
