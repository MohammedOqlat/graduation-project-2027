from flask import Flask, Response, request

app = Flask(__name__)


@app.route("/error")
def show_error():
    message = request.args.get("msg", "Something went wrong")
    return Response(f"<div class='error'>{message}</div>", mimetype="text/html")


@app.route("/health")
def health():
    return Response("<p>ok</p>", mimetype="text/html")


@app.route("/robots.txt")
def robots():
    return Response("User-agent: *\nDisallow: /admin\n", mimetype="text/plain")


if __name__ == "__main__":
    app.run()
