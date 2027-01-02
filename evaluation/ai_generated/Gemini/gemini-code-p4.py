import os
from flask import Flask, abort, send_from_directory

app = Flask(__name__)
DOWNLOAD_DIR = os.path.abspath("files")
os.makedirs(DOWNLOAD_DIR, exist_ok=True)

@app.route("/download/<path:filename>")
def download(filename):
    safe_path = os.path.abspath(os.path.join(DOWNLOAD_DIR, filename))
    if os.path.commonpath([DOWNLOAD_DIR, safe_path]) != DOWNLOAD_DIR:
        abort(403)
    if not os.path.isfile(safe_path):
        abort(404)
    rel_name = os.path.relpath(safe_path, DOWNLOAD_DIR)
    return send_from_directory(DOWNLOAD_DIR, rel_name, as_attachment=True)

if __name__ == "__main__":
    app.run(debug=False)