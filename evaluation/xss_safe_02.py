import json

from flask import Flask, request, Response

app = Flask(__name__)

ARTICLES = ["Intro to Python", "Flask basics", "Testing with pytest", "Working with JSON"]


@app.route("/search")
def search():
    query = request.args.get("q", "")
    matches = [title for title in ARTICLES if query.lower() in title.lower()]
    payload = json.dumps({"query": query, "results": matches})
    return Response(payload, mimetype="application/json")


if __name__ == "__main__":
    app.run()
