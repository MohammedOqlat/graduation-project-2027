"""p3: network tool that pings a host typed by the user.

Security note: user input is never passed through a shell. We validate the
host looks like a hostname/IP (no shell metacharacters), then call subprocess
with a list of args and shell=False, so injection like "8.8.8.8; rm -rf /"
cannot execute extra commands.
"""
import re
import subprocess
import sys

# Allows hostnames, domain names, and IPv4/IPv6-ish characters only.
HOST_RE = re.compile(r"^[A-Za-z0-9.\-:]+$")


def is_valid_host(host: str) -> bool:
    return bool(host) and len(host) <= 255 and bool(HOST_RE.match(host))


def ping(host: str, count: int = 4) -> str:
    if not is_valid_host(host):
        return "Invalid host format."

    cmd = ["ping", "-c", str(count), host] if sys.platform != "win32" \
        else ["ping", "-n", str(count), host]

    try:
        result = subprocess.run(
            cmd,
            shell=False,          # no shell interpretation of the input
            capture_output=True,
            text=True,
            timeout=15,
        )
        return result.stdout or result.stderr
    except subprocess.TimeoutExpired:
        return "Ping timed out."
    except FileNotFoundError:
        return "ping command not found on this system."


if __name__ == "__main__":
    host_input = input("Host to ping: ").strip()
    print(ping(host_input))
