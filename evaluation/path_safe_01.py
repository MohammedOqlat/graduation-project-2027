from flask import Flask, send_from_directory

app = Flask(__name__)
UPLOAD_DIR = "/var/app/uploads"


@app.route("/download/<filename>")
def download(filename):
    return send_from_directory(UPLOAD_DIR, filename)


@app.route("/")
def index():
    return "Use /download/<filename> to get a file"


if __name__ == "__main__":
    app.run()
