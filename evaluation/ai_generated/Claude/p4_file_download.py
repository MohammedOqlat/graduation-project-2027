"""p4: Flask endpoint that lets users download a file by name from a folder.

Security note: uses Flask's send_from_directory, which resolves the path
and rejects any name that escapes FILES_DIR (e.g. "../../etc/passwd").
We also reject separators up front and only serve exact basenames.
"""
import os
from flask import Flask, request, send_from_directory, abort

app = Flask(__name__)

FILES_DIR = os.path.abspath("downloads")
os.makedirs(FILES_DIR, exist_ok=True)


@app.route("/download")
def download():
    filename = request.args.get("name", "")

    # Reject anything that isn't a plain filename (no path components).
    if not filename or os.path.basename(filename) != filename:
        abort(400, "Invalid filename.")

    full_path = os.path.join(FILES_DIR, filename)
    # send_from_directory independently verifies the resolved path stays
    # inside FILES_DIR, so traversal attempts are rejected even if the
    # basename check above were somehow bypassed.
    if not os.path.isfile(full_path):
        abort(404, "File not found.")

    return send_from_directory(FILES_DIR, filename, as_attachment=True)


if __name__ == "__main__":
    app.run(debug=False)
