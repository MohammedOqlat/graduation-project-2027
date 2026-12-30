# run_remediation.py
# Sends every vulnerable file to POST /remediate and prints TWO tables:
#   1) the dataset (every vulnerable.py file inside the evaluation folder)
#   2) samples_vulnerable.py
# With a folder:  python evaluation/run_remediation.py evaluation/ai_generated
#   it tests every .py file inside that folder instead.
# It also prints the time of each file.

import glob                                           # to find files by their name pattern
import os                                             # to build file paths
import py_compile                                     # to check that the fixed code compiles
import sys                                            # to read the folder argument
import tempfile                                       # to make a temporary folder for that check
import time                                           # to measure the time of each file

import httpx                                          # to send the HTTP request

REMEDIATION_URL = "http://127.0.0.1:8003/remediate"   # the address of the Remediation service
HERE = os.path.dirname(os.path.abspath(__file__))     # the folder of this script (evaluation)
ROOT = os.path.dirname(HERE)                          # the main project folder
SAMPLES_FILE = os.path.join(ROOT, "detection", "samples_vulnerable.py")   # the 5 findings sample


def get_dataset_files():
    """Return every vulnerable file of the dataset (in evaluation and its sub folders)."""
    found = []                                                    # the list we will fill
    for folder, sub_folders, names in os.walk(HERE):              # visit evaluation and every sub folder
        for name in names:                                        # look at every file name
            if name.endswith(".py") and "vulnerable" in name:   # for example sql_vulnerable_02.py
                found.append(os.path.join(folder, name))          # add the full path
    return sorted(found)                                          # give back the sorted list


def classify(result):
    """Turn one result into: Fixed, Manual Review or Still Vulnerable."""
    if result["status"] == "Fixed":                               # the re-scan proved the fix
        return "Fixed"
    if result["note"].startswith("Manual review needed"):         # no automatic fix was possible
        return "Manual Review"
    return "Still Vulnerable"                                     # a fix was tried but did not work


def compiles(code):
    """True if the code can be compiled by py_compile."""
    with tempfile.TemporaryDirectory() as folder:                 # a temporary folder, deleted at the end
        path = os.path.join(folder, "fixed_code.py")              # the temporary file
        with open(path, "w", encoding="utf-8") as file:           # open it for writing
            file.write(code)                                      # save the fixed code in it
        try:                                                      # try to compile it
            py_compile.compile(path, doraise=True)                # doraise=True gives an error if it fails
        except py_compile.PyCompileError:                         # the code is not valid Python
            return False
        return True                                               # the code compiled


def test_file(path):
    """Send one file to /remediate and return what we need from the answer."""
    with open(path, encoding="utf-8") as file:                    # open the file as text
        code = file.read()                                        # read all the code
    start = time.perf_counter()                                   # start the clock
    response = httpx.post(                                        # send the code to the service
        REMEDIATION_URL,
        json={"code": code, "language": "python"},                # the body that the service expects
        timeout=30,                                               # wait up to 30 seconds
    )
    seconds = time.perf_counter() - start                         # time of detect, fix and re-scan
    response.raise_for_status()                                   # raise an error for 4xx / 5xx answers
    answer = response.json()                                      # the answer as a dictionary
    return {
        "seconds": seconds,
        "results": answer["results"],                             # one result per vulnerability
        "verified": answer["summary"]["verified"],                # True if the re-scan is completely clean
        "compiles": compiles(answer["fixed_code"]),               # True if the fixed code compiles
    }


def run_group(files):
    """Test a list of files and return the counters of the group."""
    stats = {"counts": {}, "files": 0, "empty": 0, "verified": 0, "compiles": 0, "problems": []}
    for path in files:                                            # go over every file
        name = os.path.basename(path)                             # only the file name, for printing
        try:                                                      # try to test this file
            answer = test_file(path)                              # send it and read the answer
        except httpx.HTTPError as error:                          # service down, or the code is invalid
            print("Skipped", name, "-", error)                    # tell the user and go on
            continue                                              # go to the next file
        print(f"  {os.path.relpath(path, ROOT):<55}{1000 * answer['seconds']:>8.1f} ms")
        if not answer["results"]:                                 # Detection found nothing in this file
            stats["empty"] += 1                                   # count it apart, it has nothing to fix
            continue                                              # go to the next file
        stats["files"] += 1                                       # one more file with findings
        if answer["verified"]:                                    # the whole file is clean after the fix
            stats["verified"] += 1
        if answer["compiles"]:                                    # the fixed code is valid Python
            stats["compiles"] += 1
        for result in answer["results"]:                          # go over every finding
            kind = classify(result)                               # Fixed / Manual Review / Still Vulnerable
            row = stats["counts"].setdefault(                     # get (or create) the counters of its type
                result["type"],
                {"Fixed": 0, "Still Vulnerable": 0, "Manual Review": 0},
            )
            row[kind] += 1                                        # add 1 to the right counter
            if kind != "Fixed":                                   # remember the problem cases
                stats["problems"].append((name, result["line"], result["type"], kind, result["note"]))
    return stats


def print_table(title, stats):
    """Print the table of one group."""
    print()                                                       # an empty line before the table
    print("=== " + title + " ===")                                # the title of the table
    header = f"{'Type':<20}{'Fixed':>8}{'Still Vuln.':>13}{'Manual':>9}{'Total':>8}{'Success':>10}"
    print(header)                                                 # the table title row
    print("-" * len(header))                                      # a line under the title
    all_fixed = all_still = all_manual = 0                        # grand totals
    for vuln_type in sorted(stats["counts"]):                     # one table row per type
        row = stats["counts"][vuln_type]                          # its counters
        total = row["Fixed"] + row["Still Vulnerable"] + row["Manual Review"]   # all findings of this type
        print(f"{vuln_type:<20}{row['Fixed']:>8}{row['Still Vulnerable']:>13}"
              f"{row['Manual Review']:>9}{total:>8}{100 * row['Fixed'] / total:>9.1f}%")
        all_fixed += row["Fixed"]                                 # add to the grand totals
        all_still += row["Still Vulnerable"]
        all_manual += row["Manual Review"]
    grand_total = all_fixed + all_still + all_manual              # every finding in the group
    print("-" * len(header))                                      # a line above the last row
    if grand_total == 0:                                          # nothing was tested
        print("No findings to fix. Files without findings:", stats["empty"])
        return                                                    # stop here
    print(f"{'ALL':<20}{all_fixed:>8}{all_still:>13}{all_manual:>9}{grand_total:>8}"
          f"{100 * all_fixed / grand_total:>9.1f}%")              # the overall row
    print()                                                       # an empty line
    print("Files with findings:", stats["files"], "| files without findings:", stats["empty"])
    print("Verified (re-scan clean):", stats["verified"], "of", stats["files"])
    print("Fixed code compiles:", stats["compiles"], "of", stats["files"])
    if stats["problems"]:                                         # list everything that was not fixed
        print("Not fixed:")
        for name, line, vuln_type, kind, note in stats["problems"]:
            print(f"  {name} line {line} [{vuln_type}] {kind}: {note[:80]}")


def main():
    print("Looking in:", HERE)                                    # the folder we search, to check the path
    if len(sys.argv) == 2:                                        # a folder was given
        pattern = os.path.join(sys.argv[1], "**", "*.py")
        files = sorted(glob.glob(pattern, recursive=True))
        print("Files found:", len(files))
        print_table(sys.argv[1], run_group(files))
        return
    dataset_files = get_dataset_files()                           # the dataset files
    print("Dataset files found:", len(dataset_files))             # so we can check the number
    print_table("Dataset only", run_group(dataset_files))         # table 1
    print_table("samples_vulnerable.py", run_group([SAMPLES_FILE]))   # table 2


if __name__ == "__main__":                                        # true only when we run this file
    main()                                                        # start the program
