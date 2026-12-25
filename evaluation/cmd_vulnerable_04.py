import subprocess
from flask import Flask, request

app = Flask(__name__)


@app.route("/convert")
def convert():
    filename = request.args.get("file", "")
    subprocess.run("convert " + filename + " output.png", shell=True)
    return "Conversion started"


@app.route("/status")
def status():
    result = subprocess.run(["uptime"], capture_output=True, text=True)
    return result.stdout


if __name__ == "__main__":
    app.run()
