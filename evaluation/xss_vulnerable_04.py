from flask import Flask, request

app = Flask(__name__)


@app.route("/")
def index():
    return "<h1>Greeting service</h1><a href='/welcome'>Say hello</a>"


@app.route("/welcome")
def welcome():
    name = request.args.get("name", "guest")
    return "<h2>Welcome, " + name + "!</h2><p>Glad to see you.</p>"


@app.route("/about")
def about():
    return "<p>This page is static.</p>"


if __name__ == "__main__":
    app.run(debug=False)
