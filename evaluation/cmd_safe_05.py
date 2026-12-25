import shlex
import subprocess


def list_folder(folder):
    """List a folder. The folder name is quoted before it reaches the shell."""
    result = subprocess.run("ls -l " + shlex.quote(folder), shell=True, capture_output=True, text=True)
    return result.stdout


def disk_usage(folder):
    result = subprocess.run(["du", "-sh", folder], capture_output=True, text=True)
    return result.stdout


if __name__ == "__main__":
    name = input("Folder: ")
    print(list_folder(name))
    print(disk_usage(name))
