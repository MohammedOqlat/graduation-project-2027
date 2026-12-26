import html
from flask import Flask, request

app = Flask(__name__)


@app.route("/")
def index():
    return "<h1>Search</h1><form action='/search'><input name='q'></form>"


@app.route("/search")
def search():
    query = request.args.get("q", "")
    return f"<p>You searched for: {html.escape(query)}</p>"


@app.route("/comment", methods=["POST"])
def comment():
    text = html.escape(request.form.get("text", ""))
    return f"<p>Saved: {html.escape(text)}</p>"


if __name__ == "__main__":
    app.run()
