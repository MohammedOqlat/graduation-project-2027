import os
import subprocess


def clear_screen():
    os.system("clear")


def git_log(branch):
    """Show the last five commits of a branch."""
    result = subprocess.run(["git", "log", "-n", "5", branch], capture_output=True, text=True)
    return result.stdout


def main():
    clear_screen()
    branch = input("Branch name: ").strip()
    print(git_log(branch))


if __name__ == "__main__":
    main()
