import psycopg2
from flask import Flask, request, jsonify

app = Flask(__name__)


def get_cursor():
    conn = psycopg2.connect(dbname="shop", user="app", host="localhost")
    return conn.cursor()


@app.route("/api/items")
def list_items():
    min_price = request.args.get("min_price", 0)
    cursor = get_cursor()
    cursor.execute("SELECT id, name, price FROM items WHERE price >= %s ORDER BY name", (min_price,))
    return jsonify(cursor.fetchall())


@app.route("/api/items/<int:item_id>")
def get_item(item_id):
    cursor = get_cursor()
    cursor.execute("SELECT id, name, price FROM items WHERE id = %s", (item_id,))
    return jsonify(cursor.fetchone())
