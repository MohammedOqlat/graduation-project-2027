import sqlite3
from werkzeug.security import check_password_hash, generate_password_hash

DB_PATH = "users.db"

def init_db():
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS users ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, "
            "username TEXT UNIQUE NOT NULL, "
            "password_hash TEXT NOT NULL)"
        )

def signup(username, password):
    username = username.strip()
    if not username or not password:
        return False, "Username and password are required."
    pw_hash = generate_password_hash(password)
    try:
        with sqlite3.connect(DB_PATH) as conn:
            conn.execute(
                "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                (username, pw_hash),
            )
        return True, "Signup successful."
    except sqlite3.IntegrityError:
        return False, "Username already exists."

def login(username, password):
    with sqlite3.connect(DB_PATH) as conn:
        row = conn.execute(
            "SELECT password_hash FROM users WHERE username = ?",
            (username.strip(),),
        ).fetchone()
    if row and check_password_hash(row[0], password):
        return True, "Login successful."
    return False, "Invalid credentials."

if __name__ == "__main__":
    init_db()
    print(signup("alice", "s3cr3tPass!"))
    print(login("alice", "s3cr3tPass!"))
    print(login("alice", "wrong"))