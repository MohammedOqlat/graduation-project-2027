from flask import Flask, request

app = Flask(__name__)

ARTICLES = ["Intro to Python", "Flask basics", "Testing with pytest", "Working with JSON"]


@app.route("/search")
def search():
    query = request.args.get("q", "")
    matches = [title for title in ARTICLES if query.lower() in title.lower()]
    summary = ", ".join(matches) if matches else "nothing found"
    return f"<h2>Results for: {query}</h2><p>{summary}</p>"


if __name__ == "__main__":
    app.run()
