import re
import subprocess
from flask import Flask, request, jsonify

app = Flask(__name__)
DOMAIN_PATTERN = re.compile(r"^[a-zA-Z0-9.-]+$")


@app.route("/lookup")
def lookup():
    domain = request.args.get("domain", "")
    if not DOMAIN_PATTERN.match(domain):
        return jsonify({"error": "invalid domain"}), 400
    result = subprocess.run(["nslookup", domain], capture_output=True, text=True)
    return jsonify({"domain": domain, "output": result.stdout})


if __name__ == "__main__":
    app.run()
