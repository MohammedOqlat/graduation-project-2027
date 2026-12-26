import os
from flask import Flask, send_file

app = Flask(__name__)
UPLOAD_DIR = "/var/app/uploads"


@app.route("/download/<filename>")
def download(filename):
    return send_file(os.path.join(UPLOAD_DIR, filename))


@app.route("/")
def index():
    return "Use /download/<filename> to get a file"


if __name__ == "__main__":
    app.run()
