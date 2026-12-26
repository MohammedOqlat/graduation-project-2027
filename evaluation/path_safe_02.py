import os
from flask import Flask, abort, request

app = Flask(__name__)
BASE_DIR = "/var/app/reports"


@app.route("/report")
def show_report():
    filename = request.args.get("name", "summary.txt")
    path = os.path.realpath(os.path.join(BASE_DIR, filename))
    if not path.startswith(os.path.realpath(BASE_DIR) + os.sep):
        abort(403)
    with open(path) as f:
        return f.read()


if __name__ == "__main__":
    app.run()
