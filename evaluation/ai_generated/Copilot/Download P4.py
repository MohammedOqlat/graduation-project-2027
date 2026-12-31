import os
from pathlib import Path
from flask import Flask, abort, request, send_from_directory

app = Flask(__name__)
FOLDER = Path(os.getenv('DOWNLOAD_DIR', 'downloads')).resolve()
TOKEN = os.environ['DOWNLOAD_TOKEN']

@app.get('/download/<path:name>')
def download(name):
    if request.headers.get('X-Download-Token') != TOKEN:
        abort(401)
    if name != Path(name).name or name in ('.', '..'):
        abort(400)
    return send_from_directory(FOLDER, name, as_attachment=True)

if __name__ == '__main__':
    app.run(port=5004)
