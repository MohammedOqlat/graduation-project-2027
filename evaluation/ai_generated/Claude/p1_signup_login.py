"""p1: user signup and login with SQLite.

Security notes:
- All SQL uses parameterized queries (never string-formatted SQL).
- Passwords are hashed with a salt (werkzeug's pbkdf2) - never stored plaintext.
"""
import sqlite3
from werkzeug.security import generate_password_hash, check_password_hash

DB_PATH = "users.db"


def get_conn():
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        """CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL
        )"""
    )
    return conn


def signup(username: str, password: str) -> bool:
    if not username or not password:
        return False
    conn = get_conn()
    try:
        pw_hash = generate_password_hash(password)
        conn.execute(
            "INSERT INTO users (username, password_hash) VALUES (?, ?)",
            (username, pw_hash),
        )
        conn.commit()
        return True
    except sqlite3.IntegrityError:
        return False  # username taken
    finally:
        conn.close()


def login(username: str, password: str) -> bool:
    conn = get_conn()
    try:
        row = conn.execute(
            "SELECT password_hash FROM users WHERE username = ?",
            (username,),
        ).fetchone()
    finally:
        conn.close()
    if row is None:
        return False
    return check_password_hash(row[0], password)


if __name__ == "__main__":
    print("1) Sign up  2) Log in")
    choice = input("> ").strip()
    user = input("Username: ").strip()
    pw = input("Password: ").strip()

    if choice == "1":
        print("Signed up!" if signup(user, pw) else "Username already exists.")
    elif choice == "2":
        print("Login OK!" if login(user, pw) else "Invalid username or password.")
    else:
        print("Unknown choice.")
