"""p2: Flask product search page that echoes the search text.

Security note: the search text is rendered via Jinja2's autoescaping
(render_template_string with {{ }}), which HTML-escapes it. This prevents
reflected XSS - never use Markup()/`| safe` or f-string/% formatting to
build HTML with user input.
"""
from flask import Flask, request, render_template_string
from markupsafe import escape

app = Flask(__name__)

PRODUCTS = ["Laptop", "Wireless Mouse", "Mechanical Keyboard", "USB-C Hub", "Monitor"]

PAGE = """
<!doctype html>
<title>Product Search</title>
<h1>Product Search</h1>
<form method="get">
  <input type="text" name="q" value="{{ query }}" placeholder="Search products...">
  <button type="submit">Search</button>
</form>
{% if query %}
  <p>Showing results for: {{ query }}</p>
{% endif %}
<ul>
{% for p in results %}
  <li>{{ p }}</li>
{% endfor %}
</ul>
"""


@app.route("/search")
def search():
    query = request.args.get("q", "")
    if query:
        results = [p for p in PRODUCTS if query.lower() in p.lower()]
    else:
        results = PRODUCTS
    # query is passed as a template variable, not concatenated into the
    # template string, so Jinja2 autoescapes it automatically.
    return render_template_string(PAGE, query=query, results=results)


if __name__ == "__main__":
    app.run(debug=False)
