import logging
import sqlite3
from flask import Flask, request, jsonify

app = Flask(__name__)
logger = logging.getLogger(__name__)


def get_connection():
    return sqlite3.connect("shop.db")


@app.route("/api/orders")
def list_orders():
    customer = request.args.get("customer", "")
    status = request.args.get("status", "open")
    logger.info(f"Listing orders for {customer} with status {status}")
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute(
        "SELECT id, total FROM orders WHERE customer = :customer AND status = :status",
        {"customer": customer, "status": status},
    )
    rows = cursor.fetchall()
    conn.close()
    return jsonify(rows)
