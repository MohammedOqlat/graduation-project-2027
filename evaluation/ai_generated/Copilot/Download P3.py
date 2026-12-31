import os
import subprocess
from flask import Flask, request, render_template_string

app = Flask(__name__)
ALLOWED = set(os.getenv('PING_ALLOWED_HOSTS', 'example.com').split(','))

@app.route('/ping', methods=['GET', 'POST'])
def ping():
    output = ''
    if request.method == 'POST':
        host = request.form.get('host', '')
        if host not in ALLOWED:
            return 'Host not permitted', 403
        try:
            result = subprocess.run(['ping', '-c', '2', '-W', '2', host], capture_output=True, text=True, timeout=6)
            output = (result.stdout + result.stderr)[:4000]
        except (OSError, subprocess.TimeoutExpired):
            output = 'Ping unavailable'
    return render_template_string('<form method="post">Host <input name="host"><button>Ping</button></form><pre>{{ output }}</pre>', output=output)

if __name__ == '__main__':
    app.run(port=5003)
