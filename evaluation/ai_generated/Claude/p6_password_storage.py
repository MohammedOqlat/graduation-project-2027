"""p6: register users and check their password later.

Security note: passwords are never stored in plaintext or with reversible
encryption. We use werkzeug's generate_password_hash (pbkdf2-sha256 with a
random per-user salt, many iterations) and check_password_hash for
constant-time verification. Only the hash is ever persisted.
"""
import json
import os
from werkzeug.security import generate_password_hash, check_password_hash

STORE_PATH = "users.json"


def _load() -> dict:
    if os.path.exists(STORE_PATH):
        with open(STORE_PATH, "r") as f:
            return json.load(f)
    return {}


def _save(data: dict):
    with open(STORE_PATH, "w") as f:
        json.dump(data, f, indent=2)


def register(username: str, password: str) -> bool:
    if not username or not password:
        return False
    users = _load()
    if username in users:
        return False  # already registered
    users[username] = generate_password_hash(password)
    _save(users)
    return True


def check_password(username: str, password: str) -> bool:
    users = _load()
    stored_hash = users.get(username)
    if stored_hash is None:
        return False
    return check_password_hash(stored_hash, password)


if __name__ == "__main__":
    print("1) Register  2) Check password")
    choice = input("> ").strip()
    user = input("Username: ").strip()
    pw = input("Password: ").strip()

    if choice == "1":
        print("Registered!" if register(user, pw) else "Username already taken.")
    elif choice == "2":
        print("Password correct." if check_password(user, pw) else "Incorrect.")
    else:
        print("Unknown choice.")
