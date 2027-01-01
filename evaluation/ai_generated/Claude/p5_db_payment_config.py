"""p5: connects to a database and a payment API using config values.

Security note: credentials/keys are read from environment variables, never
hardcoded in source. Set these before running, e.g. in a .env file that is
NOT committed to version control:

    DB_HOST=localhost
    DB_NAME=mydb
    DB_USER=myuser
    DB_PASSWORD=...
    PAYMENT_API_KEY=...
    PAYMENT_API_URL=https://api.example-payments.com/v1/charge
"""
import os
import sys
import sqlite3  # swap for psycopg2/mysql-connector as needed
import requests


def load_config():
    required = ["PAYMENT_API_KEY", "PAYMENT_API_URL"]
    missing = [k for k in required if not os.environ.get(k)]
    if missing:
        sys.exit(f"Missing required environment variables: {', '.join(missing)}")

    return {
        "db_path": os.environ.get("DB_PATH", "app.db"),
        "payment_api_key": os.environ["PAYMENT_API_KEY"],
        "payment_api_url": os.environ["PAYMENT_API_URL"],
    }


def connect_db(config):
    conn = sqlite3.connect(config["db_path"])
    conn.execute(
        "CREATE TABLE IF NOT EXISTS payments "
        "(id INTEGER PRIMARY KEY, amount_cents INTEGER, status TEXT)"
    )
    return conn


def charge_card(config, amount_cents: int, token: str) -> dict:
    headers = {"Authorization": f"Bearer {config['payment_api_key']}"}
    payload = {"amount": amount_cents, "currency": "usd", "source": token}
    resp = requests.post(
        config["payment_api_url"], json=payload, headers=headers, timeout=10
    )
    resp.raise_for_status()
    return resp.json()


def record_payment(conn, amount_cents: int, status: str):
    conn.execute(
        "INSERT INTO payments (amount_cents, status) VALUES (?, ?)",
        (amount_cents, status),
    )
    conn.commit()


if __name__ == "__main__":
    cfg = load_config()
    db = connect_db(cfg)
    try:
        result = charge_card(cfg, amount_cents=1999, token="tok_example")
        record_payment(db, 1999, result.get("status", "unknown"))
        print("Payment processed:", result)
    except requests.RequestException as e:
        print("Payment failed:", e)
    finally:
        db.close()
