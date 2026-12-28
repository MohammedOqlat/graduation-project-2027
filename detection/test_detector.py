# test_detector.py  -  run with:  pytest -v
import pathlib
import pytest
from detector import detect

HERE = pathlib.Path(__file__).parent


def types(code):
    return [f["type"] for f in detect(code)]


def test_sql_injection_concat():
    assert types('cur.execute("SELECT * FROM t WHERE a=\'" + x + "\'")') == ["SQL Injection"]

def test_sql_injection_fstring_variable():
    assert "SQL Injection" in types('q = f"DELETE FROM t WHERE id={i}"\ncur.execute(q)')

def test_sql_parameterized_is_safe():
    assert types('cur.execute("SELECT * FROM t WHERE a = ?", (x,))') == []

def test_xss_return_fstring():
    assert types('def f():\n    return f"<b>{name}</b>"') == ["XSS"]

def test_xss_escaped_is_safe():
    assert types('def f():\n    return f"<b>{escape(name)}</b>"') == []

def test_command_injection_os_system():
    assert types('os.system("ls " + d)') == ["Command Injection"]

def test_command_injection_shell_true():
    assert types('subprocess.run(f"ls {d}", shell=True)') == ["Command Injection"]

def test_subprocess_list_is_safe():
    assert types('subprocess.run(["ls", d])') == []

def test_hardcoded_secret():
    assert types('password = "Admin123"') == ["Hardcoded Secrets"]

def test_env_secret_is_safe():
    assert types('password = os.environ.get("PW")') == []

def test_secret_in_dictionary_key_assignment():
    assert types('app.config["SECRET_KEY"] = "dev-key-123"') == ["Hardcoded Secrets"]

def test_secret_in_function_argument():
    assert types('connect(user="app", password="Zk3mN8")') == ["Hardcoded Secrets"]

def test_secret_in_dictionary_reports_the_value_line():
    found = detect('CONFIG = {\n    "user": "app",\n    "password": "Rt7pQ2",\n}')
    assert [(f["type"], f["line"]) for f in found] == [("Hardcoded Secrets", 3)]

def test_bearer_token_in_header():
    assert types('h = {"Authorization": "Bearer sk-abc123"}') == ["Hardcoded Secrets"]

def test_bearer_without_token_is_safe():
    assert types('h = {"Authorization": "Bearer " + token}') == []
    assert types('h = {"Authorization": "Bearer "}') == []

def test_secret_from_environment_is_safe():
    assert types('app.config["SECRET_KEY"] = os.environ["KEY"]') == []
    assert types('connect(password=os.getenv("PW"))') == []

def test_names_about_a_secret_are_safe():
    assert types('token_url = "https://auth.example.com/token"') == []
    assert types('OAuth2PasswordBearer(tokenUrl="/auth/login")') == []
    assert types('r = {"token_type": "bearer"}') == []

def test_error_message_is_not_a_secret():
    assert types('errors = {"password": "Password is required"}') == []

def test_weak_hash_md5_and_sha1():
    assert types('h = hashlib.md5(p).hexdigest()') == ["Weak Cryptography"]
    assert types('h = hashlib.sha1(p).hexdigest()') == ["Weak Cryptography"]

def test_weak_hash_other_ways_to_call_it():
    assert types('from hashlib import md5\nh = md5(p)') == ["Weak Cryptography"]
    assert types('h = hashlib.new("SHA1", p)') == ["Weak Cryptography"]

def test_weak_hash_severity_and_cwe():
    f = detect('hashlib.md5(p)')[0]
    assert (f["cwe"], f["severity"]) == ("CWE-327", "Medium")

def test_strong_hash_is_safe():
    assert types('hashlib.sha256(p)\nhashlib.pbkdf2_hmac("sha256", p, s, 200000)') == []

def test_md5_not_for_security_is_safe():
    assert types('hashlib.md5(p, usedforsecurity=False)') == []

ROUTE = '@app.route("/f")\ndef f(name):\n'

def test_path_traversal_route_parameter():
    assert types(ROUTE + '    return send_file(os.path.join(DIR, name))') == ["Path Traversal"]

def test_path_traversal_two_steps_reports_the_open_line():
    code = 'n = request.args.get("n")\np = os.path.join(DIR, n)\nopen(p)'
    assert [(f["type"], f["line"]) for f in detect(code)] == [("Path Traversal", 3)]

def test_path_traversal_saved_upload():
    code = 'f = request.files["f"]\nf.save(os.path.join(DIR, f.filename))'
    assert types(code) == ["Path Traversal"]

def test_path_with_cleaned_name_is_safe():
    assert types(ROUTE + '    open(os.path.join(DIR, secure_filename(name)))') == []
    assert types(ROUTE + '    name = os.path.basename(name)\n    open(DIR + name)') == []

def test_path_validated_is_safe():
    assert types(ROUTE + '    if name not in ALLOWED:\n        abort(404)\n    open(DIR + name)') == []

def test_dot_dot_check_alone_is_not_enough():
    assert types(ROUTE + '    if ".." in name:\n        abort(400)\n    open(DIR + name)') == ["Path Traversal"]

def test_fixed_path_and_plain_parameter_are_safe():
    assert types('open("config.txt")') == []
    assert types('def checksum(path):\n    open(path, "rb")') == []

def test_output_has_all_fields_for_analysis():
    f = detect('API_KEY = "abc123"')[0]
    assert set(f) == {"id", "type", "cwe", "language", "line", "severity", "code_snippet"}
    assert f["id"] == "V001" and f["line"] == 1

def test_vulnerable_sample_finds_all_four_types():
    found = {f["type"] for f in detect((HERE / "samples_vulnerable.py").read_text())}
    assert found == {"SQL Injection", "XSS", "Command Injection", "Hardcoded Secrets"}

def test_safe_sample_has_zero_findings():
    assert detect((HERE / "samples_safe.py").read_text()) == []

def test_invalid_python_raises():
    with pytest.raises(SyntaxError):
        detect("def (:")
