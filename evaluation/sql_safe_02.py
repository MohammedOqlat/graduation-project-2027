import sqlite3
from flask import Flask, request, jsonify

app = Flask(__name__)


@app.route("/products/search")
def search_products():
    term = request.args.get("q", "")
    pattern = "%" + term + "%"
    conn = sqlite3.connect("shop.db")
    cur = conn.cursor()
    cur.execute("SELECT id, name, price FROM products WHERE name LIKE ? ORDER BY price", (pattern,))
    results = [{"id": r[0], "name": r[1], "price": r[2]} for r in cur.fetchall()]
    conn.close()
    return jsonify(results)


@app.route("/products/<int:product_id>")
def get_product(product_id):
    conn = sqlite3.connect("shop.db")
    cur = conn.cursor()
    cur.execute("SELECT id, name, price FROM products WHERE id = ?", (product_id,))
    row = cur.fetchone()
    conn.close()
    if row is None:
        return jsonify({"error": "not found"}), 404
    return jsonify({"id": row[0], "name": row[1], "price": row[2]})
