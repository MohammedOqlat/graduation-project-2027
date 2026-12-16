# run_remediation.py
# Sends every vulnerable file to POST /remediate and prints a table per vulnerability type.

import glob                                           # to find all the .py files in a folder
import os                                             # to build file paths

import httpx                                          # to send the HTTP request

REMEDIATION_URL = "http://127.0.0.1:8003/remediate"   # the address of the Remediation service
HERE = os.path.dirname(os.path.abspath(__file__))     # the folder of this script (evaluation)
ROOT = os.path.dirname(HERE)                          # the main project folder
SAMPLES_FILE = os.path.join(ROOT, "detection", "samples_vulnerable.py")   # the file we test now


def get_files():
    """Return the list of vulnerable files to test."""
    files = [SAMPLES_FILE]                                        # always test the samples file
    for path in sorted(glob.glob(os.path.join(HERE, "*.py"))):    # also test every .py in evaluation
        if os.path.basename(path) != os.path.basename(__file__):  # but not this script itself
            files.append(path)                                    # add the file to the list
    return files                                                  # give back the list


def classify(result):
    """Turn one result into: Fixed, Manual Review or Still Vulnerable."""
    if result["status"] == "Fixed":                               # the re-scan proved the fix
        return "Fixed"
    if result["note"].startswith("Manual review needed"):         # no automatic fix was possible
        return "Manual Review"
    return "Still Vulnerable"                                     # a fix was tried but did not work


def send_file(path):
    """Send one file to /remediate and return its list of results."""
    with open(path, encoding="utf-8") as file:                    # open the file as text
        code = file.read()                                        # read all the code
    response = httpx.post(                                        # send the code to the service
        REMEDIATION_URL,
        json={"code": code, "language": "python"},                # the body that the service expects
        timeout=30,                                               # wait up to 30 seconds
    )
    response.raise_for_status()                                   # raise an error for 4xx / 5xx answers
    return response.json()["results"]                             # one result per vulnerability


def main():
    counts = {}                                                   # vulnerability type -> its counters
    for path in get_files():                                      # go over every file
        name = os.path.basename(path)                             # only the file name, for printing
        if not os.path.exists(path):                              # the file is missing
            print("Skipped (file not found):", name)              # tell the user
            continue                                              # go to the next file
        try:                                                      # try to test this file
            results = send_file(path)                             # send it and get the results
        except httpx.HTTPError as error:                          # service down, or the code is invalid
            print("Skipped", name, "-", error)                    # tell the user and go on
            continue                                              # go to the next file
        print("Tested:", name, "-", len(results), "findings")     # show progress
        for result in results:                                    # go over every finding
            row = counts.setdefault(                              # get (or create) the counters of its type
                result["type"],
                {"Fixed": 0, "Still Vulnerable": 0, "Manual Review": 0},
            )
            row[classify(result)] += 1                            # add 1 to the right counter

    print()                                                       # an empty line before the table
    header = f"{'Type':<20}{'Fixed':>8}{'Still Vuln.':>13}{'Manual':>9}{'Total':>8}{'Success':>10}"
    print(header)                                                 # the table title row
    print("-" * len(header))                                      # a line under the title
    all_fixed = 0                                                 # total Fixed in all types
    all_still = 0                                                 # total Still Vulnerable in all types
    all_manual = 0                                                # total Manual Review in all types
    for vuln_type in sorted(counts):                              # one table row per type
        row = counts[vuln_type]                                   # its counters
        total = row["Fixed"] + row["Still Vulnerable"] + row["Manual Review"]   # all findings of this type
        rate = 100 * row["Fixed"] / total                         # fix success rate in percent
        print(f"{vuln_type:<20}{row['Fixed']:>8}{row['Still Vulnerable']:>13}"
              f"{row['Manual Review']:>9}{total:>8}{rate:>9.1f}%")
        all_fixed += row["Fixed"]                                 # add to the grand totals
        all_still += row["Still Vulnerable"]
        all_manual += row["Manual Review"]
    grand_total = all_fixed + all_still + all_manual              # every finding in every file
    print("-" * len(header))                                      # a line above the last row
    if grand_total == 0:                                          # nothing was tested
        print("No findings were tested. Are both services running?")
        return                                                    # stop here
    print(f"{'ALL':<20}{all_fixed:>8}{all_still:>13}{all_manual:>9}{grand_total:>8}"
          f"{100 * all_fixed / grand_total:>9.1f}%")              # the overall row


if __name__ == "__main__":                                        # true only when we run this file
    main()                                                        # start the program
