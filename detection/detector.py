# detector.py
# SCANIX - Detection part (Mohammed)
#
# Input : Python source code as a string
# Output: a list of findings. Each finding is a dictionary with the fields
#         that the Analysis service expects:
#         id, type, cwe, language, line, severity, code_snippet
#
# Idea: we do NOT search the code like plain text. We ask Python's "ast"
# module to read the code and give us a tree of its real structure
# (assignments, function calls, f-strings...). Then we walk over the tree
# and check 6 simple rules. This gives fewer false alarms than text search.

import ast
import re


# =====================================================================
# PART 1: Settings (the things we may want to change later)
# =====================================================================

# For each vulnerability type: its CWE number and its severity
RULES = {
    "SQL Injection":     {"cwe": "CWE-89",  "severity": "High"},
    "XSS":               {"cwe": "CWE-79",  "severity": "High"},
    "Command Injection": {"cwe": "CWE-78",  "severity": "Critical"},
    "Hardcoded Secrets": {"cwe": "CWE-798", "severity": "Critical"},
    "Weak Cryptography": {"cwe": "CWE-327", "severity": "Medium"},
    "Path Traversal":    {"cwe": "CWE-22",  "severity": "High"},
}

# If a variable name contains one of these words, it may hold a secret
SECRET_WORDS = [
    "password", "passwd", "pwd", "secret", "token",
    "api_key", "api-key", "apikey",
    "private_key", "private-key", "privatekey",
]

# A name with one of these endings is ABOUT a secret, it is not the secret
# itself, like token_url or token_type
NOT_SECRET_ENDINGS = ("url", "uri", "endpoint", "_type", "_field", "_header")

# Words that can come before a token, like "Bearer sk-123"
AUTH_SCHEMES = ["bearer", "basic", "token"]

# Values that are clearly not real secrets
FAKE_VALUES = ["", "changeme", "your_api_key", "your-api-key", "xxx", "xxxx", "none", "null"]

# Functions that make text safe. If one of them is used, we do NOT report.
SAFE_FUNCTIONS = ["escape", "quote", "quote_plus", "bleach", "clean"]

# Functions that run a database query
SQL_FUNCTIONS = ["execute", "executemany", "executescript"]

# Hash functions in hashlib that are too weak for security
WEAK_HASHES = ["md5", "sha1"]

# Parts of a web request that the user controls, like request.args
REQUEST_DATA = ["args", "form", "values", "files", "json", "data", "cookies",
                "headers", "query_params", "path_params", "GET", "POST"]

# Decorators that make a function a web page, like @app.route(...)
ROUTE_WORDS = ["route", "get", "post", "put", "delete", "patch"]

# The result of these functions cannot leave the folder
SAFE_PATH_FUNCTIONS = ["basename", "secure_filename", "int", "len"]

# Functions that send HTML to the browser
HTML_FUNCTIONS = ["render_template_string", "HTMLResponse", "make_response", "Markup"]

# Text patterns (regular expressions)
# \b means "whole word", so "select" matches but "selected" does not
SQL_PATTERN = re.compile(r"\b(select|insert|update|delete|drop|where)\b", re.IGNORECASE)
# a "<" followed by a letter or "/" means an HTML tag, like <h1> or </div>
HTML_PATTERN = re.compile(r"<\s*[a-zA-Z/]")


# =====================================================================
# PART 2: Small helper functions (each one does one simple job)
# =====================================================================

def get_name(node):
    """Return the name of a function as text.
    Example: the call os.system(...) gives "os.system"."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        before_dot = get_name(node.value)
        if before_dot:
            return before_dot + "." + node.attr
        return node.attr
    return ""


def is_built_string(node):
    """True if the text is BUILT from other values (not a fixed text).
    These 4 ways return True:
        f"SELECT {x}"           (f-string)
        "SELECT " + x           (plus)
        "SELECT %s" % x         (percent)
        "SELECT {}".format(x)   (format)
    A fixed text like "SELECT 1" returns False."""
    # 1) f-string: it must contain at least one {value}
    if isinstance(node, ast.JoinedStr):
        for part in node.values:
            if isinstance(part, ast.FormattedValue):
                return True
        return False

    # 2) joining with + or %
    #    it is only "built" if at least one side is NOT a fixed value
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        left_is_fixed = isinstance(node.left, ast.Constant)
        right_is_fixed = isinstance(node.right, ast.Constant)
        if left_is_fixed and right_is_fixed:
            return False
        return True

    # 3) "....".format(...)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        if node.func.attr == "format":
            return True

    return False


def comes_from(node, names):
    """True if the value of this expression comes from the user.
    names = the variables that we already know hold user values."""
    if isinstance(node, ast.Name):
        return node.id in names
    if isinstance(node, ast.Attribute):
        full_name = get_name(node)
        if full_name == "sys.argv":
            return True
        if full_name.startswith("request.") and node.attr in REQUEST_DATA:
            return True
        return comes_from(node.value, names)     # file.filename
    if isinstance(node, ast.Subscript):
        return comes_from(node.value, names)     # TABLE[key] gives a value from TABLE
    if isinstance(node, ast.Call):
        full_name = get_name(node.func)
        last_part = full_name.split(".")[-1]
        if last_part in SAFE_PATH_FUNCTIONS:
            return False
        if full_name == "input" or full_name.startswith("request."):
            return True
        if isinstance(node.func, ast.Attribute):
            if comes_from(node.func.value, names):
                return True
            if last_part == "get":               # TABLE.get(key) gives a value from TABLE
                return False
    return any(comes_from(child, names) for child in ast.iter_child_nodes(node))


def builds_a_path(node):
    """True if the expression joins pieces into one path:
    "a/" + x,  f"a/{x}",  os.path.join(a, x),  Path(a) / x"""
    for child in ast.walk(node):
        if is_built_string(child):
            return True
        if isinstance(child, ast.BinOp) and isinstance(child.op, ast.Div):
            return True
        if isinstance(child, ast.Call) and get_name(child.func) == "os.path.join":
            return True
    return False


def is_route(function):
    """True if the function has a decorator like @app.route("/x")."""
    for decorator in function.decorator_list:
        if isinstance(decorator, ast.Call) and isinstance(decorator.func, ast.Attribute):
            if decorator.func.attr in ROUTE_WORDS:
                return True
    return False


def get_fixed_text(node):
    """Collect all the fixed text pieces inside an expression.
    Example: "SELECT * FROM t WHERE a=" + x  gives  "SELECT * FROM t WHERE a=" """
    pieces = []
    for child in ast.walk(node):
        if isinstance(child, ast.Constant) and isinstance(child.value, str):
            pieces.append(child.value)
    return " ".join(pieces)


def has_safe_function(node):
    """True if escape(), quote(), ... is used anywhere inside the expression."""
    for child in ast.walk(node):
        if isinstance(child, ast.Call):
            last_part = get_name(child.func).split(".")[-1]
            if last_part in SAFE_FUNCTIONS:
                return True
    return False


def get_target_name(target):
    """Return the variable name on the left side of '='.
    password = ...      gives "password"
    self.password = ... gives "password"
    anything else       gives "" """
    if isinstance(target, ast.Name):
        return target.id
    if isinstance(target, ast.Attribute):
        return target.attr
    return ""


def looks_like_secret_name(name):
    """True if the name contains a word like password or token."""
    name = name.lower()
    if name.endswith(NOT_SECRET_ENDINGS):
        return False
    if name == "authorization":        # the HTTP header that carries a token
        return True
    for word in SECRET_WORDS:
        if word in name:
            return True
    return False


def is_real_string(node):
    """True if the node is a fixed text value, like "abc"."""
    return isinstance(node, ast.Constant) and isinstance(node.value, str)


def get_key_name(target):
    """Return the text key on the left side of '='.
    app.config["SECRET_KEY"] = ...   gives "SECRET_KEY"
    anything else                    gives "" """
    if isinstance(target, ast.Subscript) and is_real_string(target.slice):
        return target.slice.value
    return ""


def is_real_secret(value):
    """True if the fixed text looks like a real secret."""
    words = value.strip().split()
    if words and words[0].lower() in AUTH_SCHEMES:
        words = words[1:]              # "Bearer sk-123"  ->  "sk-123"
    if len(words) != 1:                # empty, or a sentence like "Password is required"
        return False
    return words[0].lower() not in FAKE_VALUES


# =====================================================================
# PART 3: The Detector class - walks over the tree and checks the rules
# =====================================================================
# ast.NodeVisitor walks over the tree for us. Whenever it meets an
# Assign node it calls visit_Assign, a Dict node calls visit_Dict, a Call
# node calls visit_Call, and a Return node calls visit_Return.
# We only write what to do there.

class Detector(ast.NodeVisitor):

    def __init__(self, source_code):
        self.code_lines = source_code.splitlines()
        self.problems = []          # everything we find (before numbering)
        self.sql_variables = set()  # variables that hold a built SQL text
        self.html_variables = set() # variables that hold a built HTML text
        self.weak_imports = set()   # names from: from hashlib import md5
        self.user_variables = set() # variables that hold a user value
        self.parameters = set()     # parameters of a normal function
        self.checked = set()        # variables that the code has validated

    def add_problem(self, vuln_type, node):
        line_number = node.lineno
        if line_number <= len(self.code_lines):
            snippet = self.code_lines[line_number - 1].strip()
        else:
            snippet = ""
        self.problems.append({
            "type": vuln_type,
            "line": line_number,
            "code_snippet": snippet,
        })

    # ------------------------------------------------------------
    # Lines like:  name = value
    # ------------------------------------------------------------
    def visit_Assign(self, node):
        for target in node.targets:
            if isinstance(target, ast.Name):
                self.remember_user_value(target.id, node.value)
            name = get_target_name(target)
            if name != "":
                self.check_hardcoded_secret(name, node.value, node)
                self.remember_built_strings(name, node.value)
            key = get_key_name(target)      # app.config["SECRET_KEY"] = "..."
            if key != "":
                self.check_hardcoded_secret(key, node.value, node)
        self.generic_visit(node)   # continue into the children

    # ------------------------------------------------------------
    # Dictionaries like:  {"password": "..."}
    # ------------------------------------------------------------
    def visit_Dict(self, node):
        for key, value in zip(node.keys, node.values):
            if key is not None and is_real_string(key):
                self.check_hardcoded_secret(key.value, value, value)
        self.generic_visit(node)

    def check_hardcoded_secret(self, name, value, node):
        """Rule 4: a secret written directly in the code.
        name  = variable, key or argument name
        value = what is given to that name
        node  = the place whose line number we report"""
        if not looks_like_secret_name(name):
            return
        if not is_real_string(value):
            return
        if not is_real_secret(value.value):
            return
        self.add_problem("Hardcoded Secrets", node)

    def remember_built_strings(self, name, value):
        """Remember variables that hold a built SQL or HTML text, so that
        we can catch the 2-step case:
            query = f"SELECT ... {x}"
            cursor.execute(query)
        """
        if not is_built_string(value):
            return
        if has_safe_function(value):
            return
        text = get_fixed_text(value)
        if SQL_PATTERN.search(text):
            self.sql_variables.add(name)
        if HTML_PATTERN.search(text):
            self.html_variables.add(name)

    # ------------------------------------------------------------
    # Functions:  def name(parameters):
    # ------------------------------------------------------------
    def visit_FunctionDef(self, node):
        # remember the outside values, to put them back at the end
        outside = (self.user_variables.copy(), self.parameters.copy(), self.checked.copy())

        for argument in node.args.posonlyargs + node.args.args + node.args.kwonlyargs:
            name = argument.arg
            self.user_variables.discard(name)
            self.parameters.discard(name)
            self.checked.discard(name)
            if not is_route(node):
                self.parameters.add(name)
            elif get_name(argument.annotation) not in ["int", "float", "bool"]:
                self.user_variables.add(name)   # the value comes from the address

        self.generic_visit(node)
        self.user_variables, self.parameters, self.checked = outside

    visit_AsyncFunctionDef = visit_FunctionDef   # the same for "async def"

    def is_risky_path(self, expression):
        """True if the user can choose where this path goes."""
        if comes_from(expression, self.user_variables):
            return True
        # a normal function that builds a path from its parameter
        return builds_a_path(expression) and comes_from(expression, self.parameters)

    def remember_user_value(self, name, value):
        """Update what we know about a variable after  name = value."""
        risky = self.is_risky_path(value)
        from_parameter = comes_from(value, self.parameters)
        self.user_variables.discard(name)
        self.parameters.discard(name)
        self.checked.discard(name)
        if risky:
            self.user_variables.add(name)
        elif from_parameter:
            self.parameters.add(name)

    # ------------------------------------------------------------
    # Lines like:  if ...:
    # ------------------------------------------------------------
    def visit_If(self, node):
        """Remember which variables the condition validates."""
        for child in ast.walk(node.test):
            # an allow list:  if page not in ALLOWED_PAGES
            if isinstance(child, ast.Compare) and isinstance(child.ops[0], (ast.In, ast.NotIn)):
                if isinstance(child.left, ast.Name) and not isinstance(child.comparators[0], ast.Constant):
                    self.checked.add(child.left.id)
            # a folder check:  if path.startswith(base_folder)
            if isinstance(child, ast.Call) and isinstance(child.func, ast.Attribute):
                if child.func.attr in ["startswith", "is_relative_to"] and child.args:
                    if not isinstance(child.args[0], ast.Constant):
                        for part in ast.walk(child.func.value):
                            if isinstance(part, ast.Name):
                                self.checked.add(part.id)
        self.generic_visit(node)

    # ------------------------------------------------------------
    # Lines like:  from hashlib import md5
    # ------------------------------------------------------------
    def visit_ImportFrom(self, node):
        if node.module == "hashlib":
            for alias in node.names:
                if alias.name in WEAK_HASHES:
                    self.weak_imports.add(alias.asname or alias.name)

    # ------------------------------------------------------------
    # Function calls like:  something(...)
    # ------------------------------------------------------------
    def visit_Call(self, node):
        function_name = get_name(node.func)
        last_part = function_name.split(".")[-1]

        self.check_weak_cryptography(node, function_name)
        self.check_path_traversal(node, function_name)

        # named arguments like:  connect(password="...")
        for keyword in node.keywords:
            if keyword.arg is not None:     # None means **something
                self.check_hardcoded_secret(keyword.arg, keyword.value, keyword.value)

        if len(node.args) > 0:
            first_argument = node.args[0]
            self.check_command_injection(node, function_name, first_argument)
            self.check_sql_injection(node, last_part, first_argument)
            self.check_xss_in_call(node, last_part, first_argument)

        self.generic_visit(node)

    def check_weak_cryptography(self, node, function_name):
        """Rule 5: MD5 or SHA-1 used for hashing."""
        # usedforsecurity=False: the developer says it is not for security
        for keyword in node.keywords:
            if keyword.arg == "usedforsecurity":
                if isinstance(keyword.value, ast.Constant) and keyword.value.value is False:
                    return

        # hashlib.md5(...)  or  md5(...) after "from hashlib import md5"
        if function_name in ["hashlib." + name for name in WEAK_HASHES]:
            self.add_problem("Weak Cryptography", node)
        elif function_name in self.weak_imports:
            self.add_problem("Weak Cryptography", node)

        # hashlib.new("md5", ...)
        elif function_name == "hashlib.new" and node.args:
            if is_real_string(node.args[0]) and node.args[0].value.lower() in WEAK_HASHES:
                self.add_problem("Weak Cryptography", node)

    def check_path_traversal(self, node, function_name):
        """Rule 6: a user value chooses which file is opened, sent or saved."""
        last_part = function_name.split(".")[-1]
        opens_a_file = function_name in ["open", "io.open"] or last_part in ["send_file", "save"]
        if not opens_a_file or not node.args:
            return
        path = node.args[0]
        if not self.is_risky_path(path):
            return
        for child in ast.walk(path):      # was it validated before?
            if isinstance(child, ast.Name) and child.id in self.checked:
                return
        self.add_problem("Path Traversal", node)

    def check_command_injection(self, node, function_name, first_argument):
        """Rule 3: user data used inside a system command."""
        if isinstance(first_argument, ast.Constant):
            return   # a fixed command is safe

        # os.system(command) or os.popen(command)
        if function_name == "os.system" or function_name == "os.popen":
            self.add_problem("Command Injection", node)
            return

        # subprocess.run(command, shell=True) (or call, Popen, ...)
        if function_name.startswith("subprocess."):
            for keyword in node.keywords:
                if keyword.arg == "shell":
                    if isinstance(keyword.value, ast.Constant) and keyword.value.value is True:
                        self.add_problem("Command Injection", node)
                        return

    def check_sql_injection(self, node, last_part, first_argument):
        """Rule 1: a built SQL text passed to execute()."""
        if last_part not in SQL_FUNCTIONS:
            return

        # Case A: the query is built inside execute(...)
        if is_built_string(first_argument):
            if SQL_PATTERN.search(get_fixed_text(first_argument)):
                self.add_problem("SQL Injection", node)
                return

        # Case B: execute(query) where "query" was built on an earlier line
        if isinstance(first_argument, ast.Name):
            if first_argument.id in self.sql_variables:
                self.add_problem("SQL Injection", node)

    def check_xss_in_call(self, node, last_part, first_argument):
        """Rule 2 (part 1): built HTML passed to a function that sends HTML."""
        if last_part in HTML_FUNCTIONS:
            if self.is_unsafe_html(first_argument):
                self.add_problem("XSS", node)

    # ------------------------------------------------------------
    # Lines like:  return something
    # ------------------------------------------------------------
    def visit_Return(self, node):
        """Rule 2 (part 2): a Flask view that returns built HTML,
        like:  return f"<h1>{name}</h1>" """
        if node.value is not None:
            if self.is_unsafe_html(node.value):
                self.add_problem("XSS", node)
        self.generic_visit(node)

    def is_unsafe_html(self, expression):
        """True if the expression is HTML built from other values
        and is NOT protected by escape()."""
        if has_safe_function(expression):
            return False
        if is_built_string(expression):
            if HTML_PATTERN.search(get_fixed_text(expression)):
                return True
        if isinstance(expression, ast.Name):
            if expression.id in self.html_variables:
                return True
        return False


# =====================================================================
# PART 4: The main function (used by main.py and by the tests)
# =====================================================================

def remove_duplicates(problems):
    """Keep only one problem for each (type, line) pair."""
    seen = set()
    unique = []
    for problem in problems:
        key = (problem["type"], problem["line"])
        if key not in seen:
            seen.add(key)
            unique.append(problem)
    return unique


def get_line(problem):
    return problem["line"]


def detect(source_code, language="python"):
    """Scan the code and return a list of findings."""
    if language != "python":
        raise ValueError("Only 'python' is supported for now")

    # Step 1: turn the code into a tree (raises SyntaxError if code is invalid)
    tree = ast.parse(source_code)

    # Step 2: walk over the tree and collect problems
    detector = Detector(source_code)
    detector.visit(tree)

    # Step 3: sort by line number, then remove duplicates
    problems = sorted(detector.problems, key=get_line)
    problems = remove_duplicates(problems)

    # Step 4: give each problem an id (V001, V002, ...) and add CWE + severity
    findings = []
    number = 1
    for problem in problems:
        rule = RULES[problem["type"]]
        findings.append({
            "id": "V" + str(number).zfill(3),
            "type": problem["type"],
            "cwe": rule["cwe"],
            "language": language,
            "line": problem["line"],
            "severity": rule["severity"],
            "code_snippet": problem["code_snippet"],
        })
        number += 1
    return findings