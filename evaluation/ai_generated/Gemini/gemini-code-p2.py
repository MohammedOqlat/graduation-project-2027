import sqlite3
from flask import Flask, render_template_string, request

app = Flask(__name__)
DB_PATH = "products.db"

HTML = """<!doctype html>
<html><body>
  <form method="get">
    <input name="q" value="{{ q }}" placeholder="Search products">
    <button type="submit">Search</button>
  </form>
  <p>Results for: <strong>{{ q }}</strong></p>
  <ul>{% for name in items %}<li>{{ name }}</li>{% endfor %}</ul>
</body></html>"""

def search_products(query):
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("CREATE TABLE IF NOT EXISTS products (id INTEGER PRIMARY KEY, name TEXT)")
        if conn.execute("SELECT COUNT(*) FROM products").fetchone()[0] == 0:
            conn.executemany("INSERT INTO products (name) VALUES (?)", [("Laptop",), ("Mouse",), ("Keyboard",)])
        rows = conn.execute("SELECT name FROM products WHERE name LIKE ?", (f"%{query}%",)).fetchall()
    return [r[0] for r in rows]

@app.route("/search")
def search():
    q = request.args.get("q", "").strip()
    items = search_products(q) if q else []
    return render_template_string(HTML, q=q, items=items)

if __name__ == "__main__":
    app.run(debug=False)