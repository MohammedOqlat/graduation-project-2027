
import os
import sqlite3
import requests
from contextlib import closing

# Configuration
DB_PATH = os.getenv("DB_PATH", "app.db")
PAYMENT_API_URL = os.getenv("PAYMENT_API_URL", "https://api.example.com/pay")
PAYMENT_API_KEY = os.getenv("PAYMENT_API_KEY")

def connect_database():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS payments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            amount REAL,
            status TEXT
        )
    """)
    conn.commit()
    return conn

def connect_payment_api(amount):
    if not PAYMENT_API_KEY:
        raise ValueError("Missing payment API key")

    response = requests.post(
        PAYMENT_API_URL,
        json={"amount": amount, "currency": "USD"},
        headers={"Authorization": f"Bearer {PAYMENT_API_KEY}"},
        timeout=15
    )
    response.raise_for_status()
    return response.json()

def process_payment(amount):
    try:
        result = connect_payment_api(amount)
        status = result.get("status", "unknown")

        with closing(connect_database()) as conn:
            conn.execute(
                "INSERT INTO payments (amount, status) VALUES (?, ?)",
                (amount, status)
            )
            conn.commit()

        print("Payment result:", result)

    except (requests.RequestException, sqlite3.Error, ValueError) as e:
        print("Error:", e)

if __name__ == "__main__":
    process_payment(25.00)
