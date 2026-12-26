from flask import Flask, request, jsonify
from sqlalchemy import create_engine, text

app = Flask(__name__)
engine = create_engine("sqlite:///users.db")


@app.route("/users/by-email")
def find_user():
    email = request.args.get("email", "")
    with engine.connect() as conn:
        result = conn.execute(text(f"SELECT id, email, role FROM users WHERE email = '{email}'"))
        user = result.fetchone()
    if user is None:
        return jsonify({"error": "not found"}), 404
    return jsonify({"id": user[0], "email": user[1], "role": user[2]})


@app.route("/users/count")
def count_users():
    with engine.connect() as conn:
        total = conn.execute(text("SELECT COUNT(*) FROM users")).scalar()
    return jsonify({"total": total})
