# run_detection.py
# Compares what Detection finds in every file with the answers in a labels file.
# A match = same type AND same line.
# Run from the repo root:
#   python evaluation/run_detection.py                      (the evaluation folder)
#   python evaluation/run_detection.py FOLDER LABELS_FILE   (any other folder)
# The file names in the labels file are relative to FOLDER, for example "chatgpt/p1.py".

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))              # the evaluation folder
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "detection"))   # so we can import detector.py

from detector import detect                                    # the same function POST /detect uses


def main():
    if len(sys.argv) == 1:                                     # no arguments: the normal test files
        folder, labels_path = HERE, os.path.join(HERE, "labels.json")
    elif len(sys.argv) == 3:                                   # a folder and a labels file
        folder, labels_path = sys.argv[1], sys.argv[2]
    else:
        sys.exit("Usage: python evaluation/run_detection.py [FOLDER LABELS_FILE]")

    with open(labels_path, encoding="utf-8") as file:
        labels = json.load(file)                               # file name -> list of real problems

    missed = []          # real problems that Detection did not report
    false_alarms = []    # reports that are not in labels.json
    per_type = {}        # type -> counters

    for name in sorted(labels):
        with open(os.path.join(folder, name), encoding="utf-8") as file:
            code = file.read()

        expected = {(item["type"], item["line"]) for item in labels[name]}
        found = {(item["type"], item["line"]) for item in detect(code)}

        for vuln_type, line in expected | found:               # every pair from either side
            row = per_type.setdefault(vuln_type, {"real": 0, "found": 0, "missed": 0, "false": 0})
            pair = (vuln_type, line)
            if pair in expected:
                row["real"] += 1
                if pair in found:
                    row["found"] += 1
                else:
                    row["missed"] += 1
                    missed.append((name, vuln_type, line))
            else:
                row["false"] += 1
                false_alarms.append((name, vuln_type, line))

    print(f"Files tested: {len(labels)}\n")
    header = f"{'Type':<20}{'Real':>6}{'Found':>7}{'Missed':>8}{'False alarms':>14}{'Rate':>9}"
    print(header)
    print("-" * len(header))
    total = {"real": 0, "found": 0, "missed": 0, "false": 0}
    for vuln_type in sorted(per_type) + ["ALL"]:
        if vuln_type == "ALL":
            row = total
            print("-" * len(header))
        else:
            row = per_type[vuln_type]
            for key in total:
                total[key] += row[key]
        rate = f"{100 * row['found'] / row['real']:.1f}%" if row["real"] else "-"
        print(f"{vuln_type:<20}{row['real']:>6}{row['found']:>7}{row['missed']:>8}{row['false']:>14}{rate:>9}")

    for title, items in (("Missed problems", missed), ("False alarms", false_alarms)):
        print(f"\n{title}: {len(items)}")
        for name, vuln_type, line in sorted(items):
            print(f"  {name}  line {line}  {vuln_type}")


if __name__ == "__main__":
    main()
