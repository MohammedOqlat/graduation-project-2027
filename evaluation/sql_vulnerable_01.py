import sqlite3
from flask import Flask, request, jsonify

app = Flask(__name__)
DATABASE = "users.db"


def get_connection():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn


@app.route("/login", methods=["POST"])
def login():
    username = request.form["username"]
    password = request.form["password"]

    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT id, role FROM users WHERE username = '" + username + "' AND password = '" + password + "'")
    user = cursor.fetchone()
    conn.close()

    if user:
        return jsonify({"status": "ok", "user_id": user["id"], "role": user["role"]})
    return jsonify({"status": "denied"}), 401
