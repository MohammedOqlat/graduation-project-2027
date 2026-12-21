import os

from flask import Flask, session, redirect, request

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ["FLASK_SECRET_KEY"]


@app.route("/login", methods=["POST"])
def login():
    session["user"] = request.form["username"]
    return redirect("/dashboard")


@app.route("/dashboard")
def dashboard():
    return "Hello, " + session.get("user", "guest")


if __name__ == "__main__":
    app.run()
