import shutil
import sys


def backup_folder(folder):
    archive = shutil.make_archive("backup", "gztar", root_dir=folder)
    print("Backup created:", archive)


def main():
    if len(sys.argv) != 2:
        print("Usage: python backup.py <folder>")
        sys.exit(1)
    backup_folder(sys.argv[1])


if __name__ == "__main__":
    main()
