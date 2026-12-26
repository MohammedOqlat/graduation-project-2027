from flask import Flask, jsonify, render_template, request

app = Flask(__name__)


@app.route("/profile")
def profile():
    username = request.args.get("user", "guest")
    return render_template("profile.html", username=username)


@app.route("/api/profile")
def profile_json():
    username = request.args.get("user", "guest")
    return jsonify({"user": username, "active": True})


@app.route("/terms")
def terms():
    return "<h1>Terms of service</h1><p>Be kind.</p>"


if __name__ == "__main__":
    app.run()
