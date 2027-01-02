import json
import os
import sqlite3
import urllib.error
import urllib.request

CONFIG = {
    "db_path": os.getenv("APP_DB_PATH", "billing.db"),
    "payment_url": os.getenv("PAYMENT_API_URL", "https://api.example.com/v1/charges"),
    "payment_key": os.getenv("PAYMENT_API_KEY", ""),
    "timeout": int(os.getenv("PAYMENT_TIMEOUT", "10")),
}

def init_db(db_path):
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS payments ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, order_id TEXT, amount_cents INTEGER, status TEXT)"
        )

def charge_order(order_id, amount_cents, cfg=CONFIG):
    if not cfg["payment_key"]:
        raise ValueError("PAYMENT_API_KEY is not configured.")
    payload = json.dumps({"order_id": order_id, "amount_cents": amount_cents}).encode()
    req = urllib.request.Request(
        cfg["payment_url"],
        data=payload,
        headers={"Authorization": f"Bearer {cfg['payment_key']}", "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=cfg["timeout"]) as resp:
            status = "paid" if 200 <= resp.status < 300 else f"http_{resp.status}"
    except urllib.error.URLError as exc:
        status = f"error:{exc.reason}"
    with sqlite3.connect(cfg["db_path"]) as conn:
        conn.execute(
            "INSERT INTO payments (order_id, amount_cents, status) VALUES (?, ?, ?)",
            (order_id, amount_cents, status),
        )
    return status

if __name__ == "__main__":
    init_db(CONFIG["db_path"])
    print("Configured DB:", CONFIG["db_path"])