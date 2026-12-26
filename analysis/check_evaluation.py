"""Checks the evaluation/ folder: run from the repo root with
    python analysis/check_evaluation.py
Only files named like sql_vulnerable_01.py / xss_safe_02.py / cmd_... / secrets_... /
crypto_... / path_... are exam files. Other files and folders (run_remediation.py,
ai_generated/) are ignored."""
import ast
import json
import os
import re
import sys

FOLDER = "evaluation"
NAME = re.compile(r"^(sql|xss|cmd|secrets|crypto|path)_(vulnerable|safe)_\d+\.py$")
TYPES = {
    "sql": "SQL Injection",
    "xss": "XSS",
    "cmd": "Command Injection",
    "secrets": "Hardcoded Secrets",
    "crypto": "Weak Cryptography",
    "path": "Path Traversal",
}
MIN_OLD = 5   # the four original types: 5 vulnerable + 5 safe
MIN_NEW = 3   # the two new types: 3 vulnerable + 3 safe (checked only once their files exist)
NEW = ("crypto", "path")


def is_sql(l):
    return ".execute(" in l and re.search(r"""( \+ |\bf["']|["']\s*%|\.format\()""", l)


def is_xss(l):
    return (("return" in l or "make_response(" in l) and "<" in l
            and re.search(r"""( \+ |\{|["']\s*%)""", l)
            and "render_template" not in l and "escape(" not in l)


def is_cmd(l):
    if "quote(" in l:
        return False
    if re.search(r"os\.(system|popen)\(", l):
        return not re.search(r"""os\.(system|popen)\(\s*["'][^"'+{%]*["']\s*\)""", l)
    if "shell=True" in l:
        return not re.search(r"""\(\s*["'][^"'+{%]*["']\s*,\s*shell=True""", l)
    return bool(re.search(r"""["'](sh|bash)["']\s*,\s*["']-c["']""", l))


def is_secret(l):
    if re.search(r"""["']https?://""", l):
        return False
    return re.search(r"""(key|secret|password|passwd|token|authorization)\w*["'\]]*\s*[=:]\s*["'][^"']{8,}["']""", l, re.I)


def is_crypto(l):
    return re.search(r"hashlib\.(md5|sha1)\(", l) and "usedforsecurity=False" not in l


def is_path(l):
    return re.search(r"\b(open|send_file)\(", l) and re.search(r"""( \+ |\bf["']|os\.path\.join\()""", l)


CHECKS = {"sql": is_sql, "xss": is_xss, "cmd": is_cmd, "secrets": is_secret,
          "crypto": is_crypto, "path": is_path}


def main():
    problems = []
    if not os.path.isdir(FOLDER):
        print("PROBLEMS: folder 'evaluation' not found. Run this from the repo root.")
        return 1
    exam = sorted(f for f in os.listdir(FOLDER) if NAME.match(f))
    ignored = sorted(f for f in os.listdir(FOLDER) if f != "labels.json" and not NAME.match(f))
    try:
        labels = json.load(open(os.path.join(FOLDER, "labels.json"), encoding="utf-8"))
    except Exception as e:
        print("PROBLEMS: cannot read labels.json:", e)
        return 1
    if set(labels) != set(exam):
        problems.append(f"labels.json keys and exam files differ: {sorted(set(labels) ^ set(exam))}")
    counts = {}
    for f in exam:
        short, kind = NAME.match(f).groups()
        counts[(short, kind)] = counts.get((short, kind), 0) + 1
        text = open(os.path.join(FOLDER, f), encoding="utf-8").read()
        lines = text.split("\n")
        if lines and lines[-1] == "":
            lines.pop()
        try:
            ast.parse(text)
        except SyntaxError as e:
            problems.append(f"{f}: syntax error line {e.lineno}")
        if not 15 <= len(lines) <= 30:
            problems.append(f"{f}: {len(lines)} lines (must be 15-30)")
        hits = [i + 1 for i, l in enumerate(lines) if CHECKS[short](l)]
        lab = labels.get(f)
        if lab is None:
            continue
        if kind == "safe":
            if lab:
                problems.append(f"{f}: safe file must have an empty list")
            if hits:
                problems.append(f"{f}: looks risky at lines {hits}")
        else:
            if len(lab) != 1 or lab[0].get("type") != TYPES[short]:
                problems.append(f"{f}: label must be one finding of type {TYPES[short]}")
            elif lab[0].get("line") not in hits:
                problems.append(f"{f}: label line {lab[0].get('line')} is not a risky line (found {hits})")
            elif len(hits) > 1:
                problems.append(f"{f}: extra risky lines {hits}")
    for short in TYPES:
        total = counts.get((short, "vulnerable"), 0) + counts.get((short, "safe"), 0)
        if short in NEW and total == 0:
            continue
        need = MIN_NEW if short in NEW else MIN_OLD
        for kind in ("vulnerable", "safe"):
            n = counts.get((short, kind), 0)
            print(f"{TYPES[short]:20s} {kind:10s} {n}")
            if n < need:
                problems.append(f"{TYPES[short]} {kind}: only {n}, need {need}")
    if ignored:
        print("Ignored (not exam files):", ignored)
    if problems:
        print("\nPROBLEMS:")
        for p in problems:
            print(" -", p)
        return 1
    print(f"\nOK: {len(exam)} exam files match labels.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
