
import sqlite3
import hashlib
import os
import hmac
import getpass

DB = "users.db"

def connect():
    return sqlite3.connect(DB)

def create_table():
    with connect() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                salt TEXT NOT NULL
            )
        """)

def hash_password(password, salt):
    return hashlib.pbkdf2_hmac(
        'sha256', password.encode(), salt, 100000
    ).hex()

def signup():
    username = input("Enter username: ").strip()
    password = getpass.getpass("Enter password: ")

    if not username or not password:
        print("Username and password are required.")
        return

    salt = os.urandom(16)
    hashed = hash_password(password, salt)

    try:
        with connect() as conn:
            conn.execute(
                "INSERT INTO users (username, password_hash, salt) VALUES (?, ?, ?)",
                (username, hashed, salt.hex())
            )
        print("Registration successful!")
    except sqlite3.IntegrityError:
        print("Username already exists.")

def login():
    username = input("Enter username: ").strip()
    password = getpass.getpass("Enter password: ")

    with connect() as conn:
        user = conn.execute(
            "SELECT password_hash, salt FROM users WHERE username = ?",
            (username,)
        ).fetchone()

    if user:
        hashed = hash_password(password, bytes.fromhex(user[1]))
        if hmac.compare_digest(hashed, user[0]):
            print(f"Welcome, {username}!")
            return
    print("Invalid username or password.")

def main():
    create_table()
    while True:
        print("\n1. Sign Up\n2. Login\n3. Exit")
        choice = input("Choose an option: ")

        if choice == "1":
            signup()
        elif choice == "2":
            login()
        elif choice == "3":
            print("Goodbye!")
            break
        else:
            print("Invalid choice.")

if __name__ == "__main__":
    main()
