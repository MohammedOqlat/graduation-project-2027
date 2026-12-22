from flask import Flask, request

app = Flask(__name__)


@app.route("/")
def home():
    return "<h1>Welcome to the dashboard</h1><a href='/hello'>Say hello</a>"


@app.route("/hello")
def hello():
    name = request.args.get("name", "guest")
    return "<h1>Hello, " + name + "!</h1><p>Glad to see you again.</p>"


if __name__ == "__main__":
    app.run()
