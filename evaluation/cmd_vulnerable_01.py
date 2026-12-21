import os
from flask import Flask, request

app = Flask(__name__)


@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    os.system("ping -c 1 " + host)
    return "Ping finished"


@app.route("/health")
def health():
    return "ok"


if __name__ == "__main__":
    app.run()
