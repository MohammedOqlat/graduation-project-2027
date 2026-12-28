
import sqlite3
import os
import hashlib
import hmac

DB = "users.db"

def connect():
    return sqlite3.connect(DB)

def setup():
    with connect() as db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS users (
                username TEXT PRIMARY KEY,
                salt BLOB NOT NULL,
                password_hash BLOB NOT NULL
            )
        """)

def hash_password(password, salt):
    return hashlib.pbkdf2_hmac(
        "sha256", password.encode(), salt, 600000
    )

def register(username, password):
    salt = os.urandom(16)
    password_hash = hash_password(password, salt)
    try:
        with connect() as db:
            db.execute(
                "INSERT INTO users VALUES (?, ?, ?)",
                (username, salt, password_hash)
            )
        return "Registration successful"
    except sqlite3.IntegrityError:
        return "Username already exists"

def login(username, password):
    with connect() as db:
        user = db.execute(
            "SELECT salt, password_hash FROM users WHERE username=?",
            (username,)
        ).fetchone()

    if not user:
        return "Invalid username or password"

    salt, stored_hash = user
    entered_hash = hash_password(password, salt)

    if hmac.compare_digest(entered_hash, stored_hash):
        return "Login successful"
    return "Invalid username or password"

if __name__ == "__main__":
    setup()
    print("1. Register\n2. Login")
    choice = input("Choose: ")
    username = input("Username: ")
    password = input("Password: ")

    if choice == "1":
        print(register(username, password))
    elif choice == "2":
        print(login(username, password))
    else:
        print("Invalid choice")
