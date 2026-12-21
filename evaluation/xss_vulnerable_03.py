from flask import Flask, request, make_response

app = Flask(__name__)
comments = []


@app.route("/comments", methods=["GET", "POST"])
def comments_page():
    if request.method == "POST":
        comments.append(request.form["comment"])
    resp = make_response("<h1>Comments</h1><p>" + "</p><p>".join(comments) + "</p>")
    resp.headers["Content-Type"] = "text/html"
    return resp


if __name__ == "__main__":
    app.run()
