from flask import Flask, abort

app = Flask(__name__)
ALLOWED_PAGES = {"terms": "terms.txt", "privacy": "privacy.txt"}


@app.route("/legal/<page>")
def legal(page):
    if page not in ALLOWED_PAGES:
        abort(404)
    with open(ALLOWED_PAGES[page]) as f:
        return f.read()


@app.route("/")
def index():
    return "Legal pages: terms, privacy"


if __name__ == "__main__":
    app.run()
