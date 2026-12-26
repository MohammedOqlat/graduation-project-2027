import hashlib
import sqlite3


def load_hash(username):
    db = sqlite3.connect("users.db")
    row = db.execute("SELECT password_hash FROM users WHERE username = ?", (username,)).fetchone()
    db.close()
    return row[0] if row else None


def check_login(username, password):
    stored = load_hash(username)
    if stored is None:
        return False
    return stored == hashlib.sha1(password.encode()).hexdigest()


if __name__ == "__main__":
    user = input("Username: ")
    pwd = input("Password: ")
    print("OK" if check_login(user, pwd) else "Wrong login")
