
import subprocess
import platform
import ipaddress

def ping_host(host):
    try:
        # Validate IP address or accept hostname
        try:
            ipaddress.ip_address(host)
        except ValueError:
            if not host.replace(".", "").replace("-", "").isalnum():
                print("Invalid hostname.")
                return

        system = platform.system().lower()
        flag = "-n" if system == "windows" else "-c"

        print(f"\nPinging {host}...\n")

        result = subprocess.run(
            ["ping", flag, "4", host],
            capture_output=True,
            text=True,
            timeout=15
        )

        print(result.stdout)

        if result.returncode == 0:
            print("Status: Host is reachable.")
        else:
            print("Status: Host is unreachable.")

    except subprocess.TimeoutExpired:
        print("Error: Ping timed out.")
    except FileNotFoundError:
        print("Error: Ping command not found.")
    except Exception as e:
        print(f"Error: {e}")

def main():
    print("=== Network Ping Tool ===")
    host = input("Enter IP address or hostname: ").strip()

    if not host:
        print("Please enter a valid host.")
        return

    ping_host(host)

if __name__ == "__main__":
    main()
