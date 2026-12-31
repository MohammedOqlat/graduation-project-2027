import os
import sqlite3
from flask import Flask, request, redirect, session
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = os.environ['FLASK_SECRET_KEY']
DB = 'users_p1.db'
with sqlite3.connect(DB) as db:
    db.execute('CREATE TABLE IF NOT EXISTS users (name TEXT PRIMARY KEY, password TEXT NOT NULL)')

@app.route('/signup', methods=['GET', 'POST'])
def signup():
    if request.method == 'GET':
        return '<form method="post">Username <input name="name"> Password <input type="password" name="password"><button>Sign up</button></form>'
    name, password = request.form.get('name', ''), request.form.get('password', '')
    if not 3 <= len(name) <= 32 or len(password) < 12:
        return 'Username must be 3-32 characters and password at least 12', 400
    try:
        with sqlite3.connect(DB) as db:
            db.execute('INSERT INTO users VALUES (?, ?)', (name, generate_password_hash(password)))
    except sqlite3.IntegrityError:
        return 'Username already exists', 409
    return redirect('/login')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'GET':
        return '<form method="post">Username <input name="name"> Password <input type="password" name="password"><button>Log in</button></form>'
    with sqlite3.connect(DB) as db:
        row = db.execute('SELECT password FROM users WHERE name=?', (request.form.get('name', ''),)).fetchone()
    if not row or not check_password_hash(row[0], request.form.get('password', '')):
        return 'Invalid credentials', 401
    session.clear()
    session['user'] = request.form['name']
    return 'Logged in successfully'

if __name__ == '__main__':
    app.run(port=5001)
