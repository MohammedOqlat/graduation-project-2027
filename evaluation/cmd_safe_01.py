import ipaddress
import subprocess
from flask import Flask, request

app = Flask(__name__)


@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return "Invalid address", 400
    subprocess.run(["ping", "-c", "1", host], check=False)
    return "Ping finished"


if __name__ == "__main__":
    app.run()
