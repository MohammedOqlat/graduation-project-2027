# test_fixers.py  -  run with:  pytest -v
# Tests for fixers.py: every fix function, on small pieces of code.
import ast                      # to turn the test code into a tree, like the remediator does

import pytest                   # the test framework

from fixers import FIXERS, CannotFix   # the fix functions and the "cannot fix" error

def run_fix(code, vuln_type, line):
    """Run the fix function of `vuln_type` on `code` and return its result."""
    tree = ast.parse(code)                       #the code as a tree
    finding = {"type": vuln_type, "line": line}  #the minimum a fixer needs
    return FIXERS[vuln_type](tree, code.splitlines(), finding)

def new_texts(fix):
    """Return the new code of every edit as a list of text lines."""
    return [edit["text"] for edit in fix["edits"]]

# ----------------- Hardcoded Secrets ------------------

def test_secret_moves_to_environment_variable():
    fix = run_fix('API_KEY = "sk-live-123"', "Hardcoded Secrets", 1)
    assert new_texts(fix) == ["API_KEY = os.environ['API_KEY']"]   # square brackets, not .get()
    assert fix["imports"] == ["os"]                               # the new code needs "import os"
    assert "API_KEY" in fix["note"]                               # the developer is told which variable to set
    assert "KeyError" in fix["note"]                              # the note explains that it fails loudly


def test_secret_does_not_use_get():
    fix = run_fix('API_KEY = "sk-live-123"', "Hardcoded Secrets", 1)
    assert ".get" not in new_texts(fix)[0]                        # .get() would return None silently


def test_secret_in_attribute_uses_attribute_name():
    fix = run_fix('self.db_password = "x"', "Hardcoded Secrets", 1)
    assert new_texts(fix) == ["self.db_password = os.environ['DB_PASSWORD']"]


def test_secret_inside_a_call_or_dictionary_is_not_replaced():
    for code in ['conn = connect(password="Zk3mN8")\n', 'h = {"password": "Zk3mN8"}\n']:
        with pytest.raises(CannotFix):
            run_fix(code, "Hardcoded Secrets", 1)


def test_secret_keeps_indentation_and_comment():
    code = 'def f():\n    password = "abc123"  # temporary'
    fix = run_fix(code, "Hardcoded Secrets", 2)
    assert new_texts(fix) == ["    password = os.environ['PASSWORD']  # temporary"]







# ---------- SQL Injection ----------

def test_sql_concatenation_with_quotes():
    code = 'cur.execute("SELECT * FROM users WHERE name = \'" + user + "\'")'
    fix = run_fix(code, "SQL Injection", 1)
    assert new_texts(fix) == ["cur.execute('SELECT * FROM users WHERE name = ?', (user,))"]
    assert fix["imports"] == []                                   # no import is needed


def test_sql_fstring_with_two_values():
    code = 'cur.execute(f"SELECT * FROM t WHERE a = {a} AND b = \'{b}\'")'
    fix = run_fix(code, "SQL Injection", 1)
    assert new_texts(fix) == ["cur.execute('SELECT * FROM t WHERE a = ? AND b = ?', (a, b))"]


def test_sql_percent_format():
    fix = run_fix('cur.execute("SELECT * FROM t WHERE id = %s" % uid)', "SQL Injection", 1)
    assert new_texts(fix) == ["cur.execute('SELECT * FROM t WHERE id = ?', (uid,))"]


def test_sql_dot_format():
    fix = run_fix('cur.execute("DELETE FROM t WHERE id = {}".format(uid))', "SQL Injection", 1)
    assert new_texts(fix) == ["cur.execute('DELETE FROM t WHERE id = ?', (uid,))"]


def test_sql_two_step_changes_both_lines():
    code = 'def f():\n    query = f"SELECT * FROM t WHERE id = {i}"\n    cur.execute(query)'
    fix = run_fix(code, "SQL Injection", 3)
    assert new_texts(fix) == [
        "    cur.execute(query, (i,))",                           # the execute line
        "    query = 'SELECT * FROM t WHERE id = ?'",             # the line that built the query
    ]


def test_sql_like_pattern_needs_manual_review():
    code = 'cur.execute("SELECT * FROM t WHERE name LIKE \'%" + term + "%\'")'
    with pytest.raises(CannotFix):
        run_fix(code, "SQL Injection", 1)


def test_sql_executemany_and_executescript_are_not_fixed():
    for name in ("executemany", "executescript"):
        with pytest.raises(CannotFix):
            run_fix('cur.' + name + '("DELETE FROM t WHERE id=" + i)', "SQL Injection", 1)


def test_sql_variable_used_twice_needs_manual_review():
    code = 'def f():\n    q = f"SELECT {x}"\n    cur.execute(q)\n    cur.execute(q)'
    with pytest.raises(CannotFix):
        run_fix(code, "SQL Injection", 3)


def test_sql_variables_of_other_functions_are_not_mixed():
    code = (
        'def a():\n    q = "SELECT 1"\n    return q\n'
        'def b():\n    q = f"SELECT * FROM t WHERE id = {i}"\n    cur.execute(q)'
    )
    fix = run_fix(code, "SQL Injection", 6)                      # "q" is used once in b(), but twice in the whole file
    assert "    q = 'SELECT * FROM t WHERE id = ?'" in new_texts(fix)


# ---------- XSS ----------

def test_xss_return_fstring():
    code = 'def hello():\n    return f"<h1>Hello {name}</h1>"'
    fix = run_fix(code, "XSS", 2)
    assert new_texts(fix) == ["    return f'<h1>Hello {html.escape(str(name))}</h1>'"]
    assert fix["imports"] == ["html"]


def test_xss_concatenation():
    code = 'def hello():\n    return "<b>" + name + "</b>"'
    fix = run_fix(code, "XSS", 2)
    assert new_texts(fix) == ["    return f'<b>{html.escape(str(name))}</b>'"]


def test_xss_render_template_string():
    code = 'def hello():\n    return render_template_string("<p>%s</p>" % name)'
    fix = run_fix(code, "XSS", 2)
    assert new_texts(fix) == ["    return render_template_string(f'<p>{html.escape(str(name))}</p>')"]


def test_xss_two_step_changes_only_the_built_line():
    code = 'def hello():\n    page = f"<h1>{name}</h1>"\n    return page'
    fix = run_fix(code, "XSS", 3)
    assert new_texts(fix) == ["    page = f'<h1>{html.escape(str(name))}</h1>'"]


# ---------- Command Injection ----------

def test_command_os_system_becomes_subprocess_run():
    fix = run_fix('os.system("ping -c 1 " + host)', "Command Injection", 1)
    assert new_texts(fix) == ["subprocess.run(['ping', '-c', '1', '--', host])"]
    assert fix["imports"] == ["subprocess"]


def test_command_subprocess_shell_true_is_fixed():
    fix = run_fix('subprocess.run(f"nslookup {host}", shell=True)', "Command Injection", 1)
    assert new_texts(fix) == ["subprocess.run(['nslookup', '--', host])"]
    assert fix["imports"] == []                                   # subprocess is already imported by the user


def test_command_keeps_other_keywords():
    fix = run_fix('subprocess.run("ls " + path, shell=True, check=True)', "Command Injection", 1)
    assert new_texts(fix) == ["subprocess.run(['ls', '--', path], check=True)"]


def test_command_list_with_shell_true_only_removes_shell():
    fix = run_fix('subprocess.run(["ls", path], shell=True)', "Command Injection", 1)
    assert new_texts(fix) == ["subprocess.run(['ls', path])"]


def test_command_two_step():
    code = 'def f():\n    cmd = "ping " + host\n    os.system(cmd)'
    fix = run_fix(code, "Command Injection", 3)
    assert new_texts(fix) == ["    subprocess.run(cmd)", "    cmd = ['ping', '--', host]"]   # one "--" for both values

def test_command_double_dash_is_added_only_once():
    fix = run_fix('os.system("cp " + a + " " + b)', "Command Injection", 1)
    assert new_texts(fix) == ["subprocess.run(['cp', '--', a, b])"]   # one "--" for both values

def test_command_option_after_user_value_needs_manual_review():
    with pytest.raises(CannotFix):
        run_fix('os.system("ls " + path + " -l")', "Command Injection", 1)   # "--" would break the -l option


def test_command_with_shell_features_needs_manual_review():
    with pytest.raises(CannotFix):
        run_fix('os.system("cat " + name + " | grep error")', "Command Injection", 1)


def test_command_value_glued_to_text_needs_manual_review():
    with pytest.raises(CannotFix):
        run_fix('os.system("ls file_" + name)', "Command Injection", 1)


def test_command_popen_needs_manual_review():
    with pytest.raises(CannotFix):
        run_fix('os.popen("ls " + path)', "Command Injection", 1)


def test_command_from_plain_variable_needs_manual_review():
    with pytest.raises(CannotFix):
        run_fix('def f(cmd):\n    os.system(cmd)', "Command Injection", 2)


# ---------- General rules ----------

def test_statement_sharing_its_line_is_not_changed():
    with pytest.raises(CannotFix):
        run_fix('if ok: os.system("ls " + d)', "Command Injection", 1)


def test_wrong_line_number_needs_manual_review():
    with pytest.raises(CannotFix):
        run_fix('x = 1', "SQL Injection", 50)


# ---------- Weak Cryptography ----------

def test_weak_md5_becomes_sha256():
    fix = run_fix('digest = hashlib.md5(data).hexdigest()', "Weak Cryptography", 1)
    assert new_texts(fix) == ["digest = hashlib.sha256(data).hexdigest()"]
    assert fix["imports"] == ["hashlib"]                          # the new code needs "import hashlib"


def test_weak_sha1_becomes_sha256():
    fix = run_fix('h = hashlib.sha1(b"abc")', "Weak Cryptography", 1)
    assert new_texts(fix) == ["h = hashlib.sha256(b'abc')"]


def test_weak_two_hashes_on_one_line():
    code = 'x = hashlib.md5(a).hexdigest() + hashlib.sha1(b).hexdigest()'
    fix = run_fix(code, "Weak Cryptography", 1)
    assert new_texts(fix) == ["x = hashlib.sha256(a).hexdigest() + hashlib.sha256(b).hexdigest()"]


def test_weak_keeps_indentation_and_comment():
    code = 'def f():\n    h = hashlib.md5(data)  # old'
    fix = run_fix(code, "Weak Cryptography", 2)
    assert new_texts(fix) == ["    h = hashlib.sha256(data)  # old"]


def test_weak_note_warns_about_passwords():
    fix = run_fix('h = hashlib.md5(data)', "Weak Cryptography", 1)
    assert "bcrypt" in fix["note"] and "argon2" in fix["note"]    # the developer is told what to use for passwords


def test_weak_nothing_to_fix_needs_manual_review():
    with pytest.raises(CannotFix):
        run_fix('h = hashlib.sha256(data)', "Weak Cryptography", 1)   # already strong


def test_weak_imported_by_name_needs_manual_review():
    with pytest.raises(CannotFix):
        run_fix('h = md5(data)', "Weak Cryptography", 1)          # not written as hashlib.md5


# ---------- Path Traversal ----------

def test_path_traversal_with_base_variable():
    code = 'open(BASE + name)'  # A vulnerable path with a base variable.
    fix = run_fix(code, "Path Traversal", 1)  # Run the fixer.
    assert new_texts(fix) == ["open(BASE + os.path.basename(name))"]  # Check the fixed code.
    assert fix["imports"] == ["os"]  # The fixed code needs os.


def test_path_traversal_with_fixed_directory():
    code = 'open("uploads/" + name)'  # A vulnerable path with a fixed directory.
    fix = run_fix(code, "Path Traversal", 1)  # Run the fixer.
    assert new_texts(fix) == ["open('uploads/' + os.path.basename(name))"]  # Check the fixed path.


def test_path_traversal_keeps_file_mode():
    code = 'open(BASE + name, "r")'  # Open the file in read mode.
    fix = run_fix(code, "Path Traversal", 1)  # Run the fixer.
    assert new_texts(fix) == ["open(BASE + os.path.basename(name), 'r')"]  # Keep the read mode.


def test_path_traversal_keeps_indentation_and_comment():
    code = 'def f():\n    open(BASE + name)  # read file'  # Code inside a function.
    fix = run_fix(code, "Path Traversal", 2)  # Fix the second line.
    assert new_texts(fix) == ["    open(BASE + os.path.basename(name))  # read file"]  # Keep indentation and comment.


def test_path_traversal_plain_variable_needs_manual_review():
    code = 'open(name)'  # There is no clear base directory.
    with pytest.raises(CannotFix):  # Expect manual review.
        run_fix(code, "Path Traversal", 1)  # Try to fix the path.


def test_path_traversal_complex_path_needs_manual_review():
    code = 'open(BASE + folder + name)'  # A path with multiple variables.
    with pytest.raises(CannotFix):  # Expect manual review.
        run_fix(code, "Path Traversal", 1)  # Try to fix the complex path.


def test_path_traversal_function_call_needs_manual_review():
    code = 'open(BASE + get_filename())'  # The file name comes from a function.
    with pytest.raises(CannotFix):  # Expect manual review.
        run_fix(code, "Path Traversal", 1)  # Try to fix the path.


def test_path_traversal_missing_separator_needs_manual_review():
    code = 'open("uploads" + name)'  # The base has no trailing separator.
    with pytest.raises(CannotFix):  # Expect manual review.
        run_fix(code, "Path Traversal", 1)  # Try to fix the path.


def test_path_traversal_note_explains_fix():
    fix = run_fix('open(BASE + name)', "Path Traversal", 1)  # Run the fixer.
    assert "basename" in fix["note"]  # The note explains the fix.
    assert "symbolic links" in fix["note"]  # The note explains a limitation.


def test_path_traversal_fixed_code_compiles():
    fix = run_fix('open(BASE + name)', "Path Traversal", 1)  # Run the fixer.
    code = "import os\n" + new_texts(fix)[0]  # Build the fixed code with its import.
    compile(code, "<test>", "exec")  # Check that the fixed code compiles.


# ---------- Robustness: tricky code shapes ----------

def apply_fix(code, fix):
    """Apply the edits of a fix to the code and return the new code (like the remediator does)."""
    lines = code.splitlines()                                     # the code as a list of lines
    for edit in sorted(fix["edits"], key=lambda e: e["start"], reverse=True):   # last edit first, so line numbers stay correct
        lines[edit["start"] - 1:edit["end"]] = [edit["text"]]     # replace the old lines by the new text
    return "\n".join(lines)                                       # join the lines back into one text


TRICKY_CASES = [
    pytest.param(                                                 # a call written on 3 lines
        'def f():\n    cur.execute(\n        "SELECT * FROM users WHERE name = \'" + user + "\'"\n    )',
        "SQL Injection", 2,
        "    cur.execute('SELECT * FROM users WHERE name = ?', (user,))",
        id="ROB-01-multiline-sql"),
    pytest.param(                                                 # os.system written on 3 lines
        'def f():\n    os.system(\n        "ping -c 1 " + host\n    )',
        "Command Injection", 2,
        "    subprocess.run(['ping', '-c', '1', '--', host])",
        id="ROB-02-multiline-command"),
    pytest.param(                                                 # a return with brackets on 3 lines
        'def f():\n    return (\n        f"<h1>{name}</h1>"\n    )',
        "XSS", 2,
        "    return f'<h1>{html.escape(str(name))}</h1>'",
        id="ROB-03-multiline-xss"),
    pytest.param(                                                 # a method inside a class
        'class Repo:\n    def find(self, name):\n        cur.execute("SELECT * FROM t WHERE n = \'" + name + "\'")',
        "SQL Injection", 3,
        "        cur.execute('SELECT * FROM t WHERE n = ?', (name,))",
        id="ROB-04-method-in-class-sql"),
    pytest.param(                                                 # a command inside a method
        'class Tool:\n    def run(self, host):\n        os.system("ping " + host)',
        "Command Injection", 3,
        "        subprocess.run(['ping', '--', host])",
        id="ROB-05-method-in-class-command"),
    pytest.param(                                                 # async def
        'async def find(name):\n    cur.execute(f"SELECT * FROM t WHERE n = \'{name}\'")',
        "SQL Injection", 2,
        "    cur.execute('SELECT * FROM t WHERE n = ?', (name,))",
        id="ROB-06-async-def-sql"),
    pytest.param(                                                 # async def with await
        'async def find(name):\n    await cur.execute(f"SELECT * FROM t WHERE n = \'{name}\'")',
        "SQL Injection", 2,
        "    await cur.execute('SELECT * FROM t WHERE n = ?', (name,))",
        id="ROB-07-async-await-sql"),
    pytest.param(                                                 # a decorated function
        '@app.route("/hello")\ndef hello():\n    return f"<h1>{name}</h1>"',
        "XSS", 3,
        "    return f'<h1>{html.escape(str(name))}</h1>'",
        id="ROB-08-decorator-xss"),
    pytest.param(                                                 # two decorators and the 2-step case
        '@app.route("/s")\n@login_required\ndef s():\n    q = f"SELECT * FROM t WHERE id = {i}"\n    cur.execute(q)',
        "SQL Injection", 5,
        "    cur.execute(q, (i,))",
        id="ROB-09-two-decorators-two-step-sql"),
    pytest.param(                                                 # a function inside a method inside a class
        'class A:\n    def m(self):\n        def inner(x):\n            os.system("ls " + x)\n        return inner',
        "Command Injection", 4,
        "            subprocess.run(['ls', '--', x])",
        id="ROB-10-nested-function-command"),
]


@pytest.mark.parametrize("code, vuln_type, line, expected", TRICKY_CASES)
def test_tricky_code_is_fixed_and_stays_valid_python(code, vuln_type, line, expected):
    fix = run_fix(code, vuln_type, line)                          # run the fixer on the tricky code
    assert new_texts(fix)[0] == expected                          # the fixed line is exactly what we expect
    ast.parse(apply_fix(code, fix))                               # the whole fixed code is still valid Python


def test_decorator_lines_are_not_touched():
    code = '@app.route("/hello")\ndef hello():\n    return f"<h1>{name}</h1>"'
    fix = run_fix(code, "XSS", 3)
    assert fix["edits"][0]["start"] == 3                          # only line 3 is replaced, not the decorator


def test_multiline_call_is_replaced_as_a_whole():
    code = 'def f():\n    cur.execute(\n        "SELECT * FROM t WHERE id = " + uid\n    )'
    fix = run_fix(code, "SQL Injection", 2)
    assert (fix["edits"][0]["start"], fix["edits"][0]["end"]) == (2, 4)   # all 3 lines become one line


# ---------- Known limitations (the tests describe what really happens) ----------

def test_known_limit_double_quotes_become_single_quotes():
    fix = run_fix('def f():\n    return f"<b>{name}</b>"', "XSS", 2)
    assert '"' not in new_texts(fix)[0]                           # ast.unparse always writes '...' (same meaning, new style)


def test_known_limit_comment_inside_a_multiline_statement_is_lost():
    code = 'cur.execute(\n    # explain\n    "SELECT * FROM t WHERE id = " + uid\n)'
    fix = run_fix(code, "SQL Injection", 1)
    assert "explain" not in new_texts(fix)[0]                     # only a comment at the END of the last line is kept