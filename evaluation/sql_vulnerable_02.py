import sqlite3
from flask import Flask, request, jsonify

app = Flask(__name__)


@app.route("/products/search")
def search_products():
    term = request.args.get("q", "")
    conn = sqlite3.connect("shop.db")
    cur = conn.cursor()
    cur.execute(f"SELECT id, name, price FROM products WHERE name LIKE '%{term}%' ORDER BY price")
    results = [{"id": r[0], "name": r[1], "price": r[2]} for r in cur.fetchall()]
    conn.close()
    return jsonify(results)


@app.route("/products/count")
def count_products():
    conn = sqlite3.connect("shop.db")
    count = conn.execute("SELECT COUNT(*) FROM products").fetchone()[0]
    conn.close()
    return jsonify({"count": count})
