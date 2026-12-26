import sys

LOG_DIR = "/var/log/myapp"


def read_log(name):
    """Return the text of one log file."""
    with open(f"{LOG_DIR}/{name}.log") as f:
        return f.read()


def main():
    if len(sys.argv) < 2:
        print("Usage: python logs.py <name>")
        return
    print(read_log(sys.argv[1]))


if __name__ == "__main__":
    main()
