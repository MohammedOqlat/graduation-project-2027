
from flask import Flask, send_from_directory, abort
from pathlib import Path
from werkzeug.utils import secure_filename

app = Flask(__name__)

DOWNLOAD_FOLDER = Path("downloads").resolve()


@app.route("/download/<filename>", methods=["GET"])
def download_file(filename):
    # Sanitize the requested filename
    safe_name = secure_filename(filename)

    if not safe_name or safe_name != filename:
        abort(400, description="Invalid filename")

    # Ensure the file exists inside the download folder
    file_path = DOWNLOAD_FOLDER / safe_name

    if not file_path.is_file():
        abort(404, description="File not found")

    # Send file as an attachment
    return send_from_directory(
        DOWNLOAD_FOLDER,
        safe_name,
        as_attachment=True
    )


if __name__ == "__main__":
    DOWNLOAD_FOLDER.mkdir(exist_ok=True)
    app.run(debug=False, host="127.0.0.1", port=5000)
