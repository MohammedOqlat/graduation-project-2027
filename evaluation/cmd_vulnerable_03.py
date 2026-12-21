import subprocess
import sys


def backup_folder(folder):
    archive = "backup.tar.gz"
    subprocess.check_output(f"tar -czf {archive} {folder}", shell=True)
    print("Backup created:", archive)


def main():
    if len(sys.argv) != 2:
        print("Usage: python backup.py <folder>")
        sys.exit(1)
    backup_folder(sys.argv[1])


if __name__ == "__main__":
    main()
