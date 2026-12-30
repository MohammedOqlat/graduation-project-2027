# run_detection.py
# Compares what Detection finds in every file with the answers in a labels file.
# A match = same type AND same line.
# Run from the repo root:
#   python evaluation/run_detection.py                      (the evaluation folder)
#   python evaluation/run_detection.py FOLDER LABELS_FILE   (any other folder)
# The file names in the labels file are relative to FOLDER, for example "chatgpt/p1.py".
# It also prints the scan time of each file, and one row per tool (the sub folder name).

import glob
import json
import os
import sys
import time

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
    per_tool = {}        # sub folder name (chatgpt, ...) -> counters
    times = []           # (file name, milliseconds)

    for name in sorted(labels):
        with open(os.path.join(folder, name), encoding="utf-8") as file:
            code = file.read()

        expected = {(item["type"], item["line"]) for item in labels[name]}
        start = time.perf_counter()
        problems = detect(code)
        times.append((name, 1000 * (time.perf_counter() - start)))
        found = {(item["type"], item["line"]) for item in problems}

        if "/" in name:                                        # for example chatgpt/p1.py
            tool = per_tool.setdefault(name.split("/")[0],
                                       {"files": 0, "real": 0, "found": 0, "missed": 0, "false": 0})
            tool["files"] += 1
            tool["real"] += len(expected)
            tool["found"] += len(expected & found)
            tool["missed"] += len(expected - found)
            tool["false"] += len(found - expected)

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

    print("Scan time per file (Detection only):")
    for name, milliseconds in times:
        print(f"  {name:<32}{milliseconds:>8.2f} ms")
    if times:
        average = sum(ms for name, ms in times) / len(times)
        print(f"  Average: {average:.2f} ms   Slowest: {max(ms for name, ms in times):.2f} ms\n")

    if len(sys.argv) == 3:                                     # warn about files with no label yet
        for path in sorted(glob.glob(os.path.join(folder, "**", "*.py"), recursive=True)):
            name = os.path.relpath(path, folder).replace(os.sep, "/")
            if name not in labels:
                print("Not labelled, so not tested:", name)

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

    if per_tool:
        print(f"\n{'Tool':<20}{'Files':>6}{'Real':>6}{'Found':>7}{'Missed':>8}{'False alarms':>14}")
        for tool, row in sorted(per_tool.items()):
            print(f"{tool:<20}{row['files']:>6}{row['real']:>6}{row['found']:>7}{row['missed']:>8}{row['false']:>14}")

    for title, items in (("Missed problems", missed), ("False alarms", false_alarms)):
        print(f"\n{title}: {len(items)}")
        for name, vuln_type, line in sorted(items):
            print(f"  {name}  line {line}  {vuln_type}")


if __name__ == "__main__":
    main()
