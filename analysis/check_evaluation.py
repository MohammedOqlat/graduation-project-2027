"""Checks the evaluation/ folder: run from the repo root with
    python analysis/check_evaluation.py
Only files named like sql_vulnerable_01.py / xss_safe_02.py / cmd_... / secrets_...
are treated as exam files. Other files (e.g. run_remediation.py) are ignored."""
import ast
import json
import os
import re
import sys

FOLDER = "evaluation"
NAME = re.compile(r"^(sql|xss|cmd|secrets)_(vulnerable|safe)_\d+\.py$")
TYPES = {"sql": "SQL Injection", "xss": "XSS", "cmd": "Command Injection", "secrets": "Hardcoded Secrets"}
MIN_PER_KIND = 3


def is_sql(l):
    return ".execute(" in l and re.search(r"""( \+ |\bf["']|["']\s*%|\.format\()""", l)


def is_xss(l):
    return ("return" in l or "make_response(" in l) and "<" in l and re.search(r"""( \+ |\{|["']\s*%)""", l) and "render_template" not in l


def is_cmd(l):
    return any(t in l for t in ("os.system(", "os.popen(", "shell=True"))


def is_secret(l):
    return re.search(r"""(key|secret|password|passwd|token|authorization)\w*["'\]]*\s*[=:]\s*["'][^"']{8,}["']""", l, re.I)


CHECKS = {"sql": is_sql, "xss": is_xss, "cmd": is_cmd, "secrets": is_secret}


def main():
    problems = []
    if not os.path.isdir(FOLDER):
        print("PROBLEMS: folder 'evaluation' not found. Run this from the repo root.")
        return 1
    exam = sorted(f for f in os.listdir(FOLDER) if NAME.match(f))
    ignored = sorted(f for f in os.listdir(FOLDER) if f.endswith(".py") and not NAME.match(f))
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
        for kind in ("vulnerable", "safe"):
            n = counts.get((short, kind), 0)
            print(f"{TYPES[short]:20s} {kind:10s} {n}")
            if n < MIN_PER_KIND:
                problems.append(f"{TYPES[short]} {kind}: only {n}, need {MIN_PER_KIND}")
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
