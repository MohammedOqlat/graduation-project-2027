import subprocess


def check_host(host):
    """Ping a host and return the output."""
    result = subprocess.run(["sh", "-c", f"ping -c 1 {host}"], capture_output=True, text=True)
    return result.stdout


def main():
    host = input("Host to check: ").strip()
    if not host:
        print("No host given")
        return
    print(check_host(host))


if __name__ == "__main__":
    main()
