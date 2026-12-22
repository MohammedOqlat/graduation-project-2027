import subprocess
from flask import Flask, request, jsonify

app = Flask(__name__)


@app.route("/lookup")
def lookup():
    domain = request.args.get("domain", "")
    result = subprocess.run("nslookup " + domain, shell=True, capture_output=True, text=True)
    return jsonify({"domain": domain, "output": result.stdout})


if __name__ == "__main__":
    app.run()
