import sqlite3
from flask import Flask, request, jsonify

app = Flask(__name__)
DB_PATH = "shop.db"


def get_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


@app.route("/api/products")
def search_products():
    term = request.args.get("q", "")
    category = request.args.get("category", "all")
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute(f"SELECT id, name, price FROM products WHERE name LIKE '%{term}%' AND category = '{category}'")
    rows = cursor.fetchall()
    conn.close()
    return jsonify([dict(row) for row in rows])
