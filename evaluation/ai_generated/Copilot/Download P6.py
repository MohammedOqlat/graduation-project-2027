import sqlite3
from getpass import getpass
from werkzeug.security import generate_password_hash, check_password_hash

DB = 'passwords_p6.db'

def register(username, password):
    if not username or len(password) < 12:
        raise ValueError('Username required; password must have at least 12 characters')
    with sqlite3.connect(DB) as db:
        db.execute('INSERT INTO users VALUES (?, ?)', (username, generate_password_hash(password)))

def verify(username, password):
    with sqlite3.connect(DB) as db:
        row = db.execute('SELECT password FROM users WHERE username=?', (username,)).fetchone()
    return bool(row and check_password_hash(row[0], password))

if __name__ == '__main__':
    with sqlite3.connect(DB) as db:
        db.execute('CREATE TABLE IF NOT EXISTS users (username TEXT PRIMARY KEY, password TEXT NOT NULL)')
    action = input('Register (r) or verify (v)? ').lower()
    username = input('Username: ')
    password = getpass('Password: ')
    if action == 'r':
        try:
            register(username, password)
            print('Registered successfully')
        except (ValueError, sqlite3.IntegrityError) as exc:
            print('Registration failed:', exc)
    elif action == 'v':
        print('Password correct' if verify(username, password) else 'Invalid credentials')
    else:
        print('Unknown action')
