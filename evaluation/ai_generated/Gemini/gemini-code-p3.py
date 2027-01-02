import ipaddress
import platform
import re
import subprocess

HOST_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}$")

def is_valid_host(host):
    host = host.strip()
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return bool(HOST_RE.match(host)) and not host.startswith("-")

def ping_host(host, count=2):
    if not is_valid_host(host):
        return 1, "Invalid hostname or IP address."
    flag = "-n" if platform.system().lower().startswith("win") else "-c"
    cmd = ["ping", flag, str(count), host.strip()]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10, shell=False)
    return proc.returncode, (proc.stdout or proc.stderr).strip()

if __name__ == "__main__":
    target = input("Host to ping: ")
    code, output = ping_host(target)
    print(f"Exit code: {code}\n{output}")