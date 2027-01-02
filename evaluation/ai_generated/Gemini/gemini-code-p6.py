import hashlib
import hmac
import os
import sqlite3

DB_PATH = "auth_store.db"
ITERATIONS = 390_000

def init_store():
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS credentials ("
            "username TEXT PRIMARY KEY, salt_hex TEXT NOT NULL, hash_hex TEXT NOT NULL)"
        )

def hash_password(password, salt=None):
    salt = salt or os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, ITERATIONS)
    return salt.hex(), digest.hex()

def register_user(username, password):
    salt_hex, hash_hex = hash_password(password)
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            "INSERT OR REPLACE INTO credentials (username, salt_hex, hash_hex) VALUES (?, ?, ?)",
            (username, salt_hex, hash_hex),
        )

def verify_password(username, password):
    with sqlite3.connect(DB_PATH) as conn:
        row = conn.execute(
            "SELECT salt_hex, hash_hex FROM credentials WHERE username = ?",
            (username,),
        ).fetchone()
    if not row:
        return False
    salt = bytes.fromhex(row[0])
    _, expected_hex = hash_password(password, salt=salt)
    return hmac.compare_digest(expected_hex, row[1])

if __name__ == "__main__":
    init_store()
    register_user("bob", "CorrectHorseBatteryStaple")
    print("Valid:", verify_password("bob", "CorrectHorseBatteryStaple"))
    print("Invalid:", verify_password("bob", "nope"))