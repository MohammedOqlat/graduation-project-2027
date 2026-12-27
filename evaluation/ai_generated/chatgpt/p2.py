
from flask import Flask, request, render_template_string

app = Flask(__name__)

HTML = """
<!DOCTYPE html>
<html>
<head>
    <title>Product Search</title>
</head>
<body>
    <h1>Product Search</h1>

    <form method="GET">
        <input type="text" name="search"
               placeholder="Enter product name"
               value="{{ search }}">
        <button type="submit">Search</button>
    </form>

    {% if search %}
        <h2>Search Results</h2>
        <p>You searched for: {{ search }}</p>
    {% endif %}
</body>
</html>
"""

@app.route("/", methods=["GET"])
def home():
    search = request.args.get("search", "").strip()
    return render_template_string(HTML, search=search)

if __name__ == "__main__":
    app.run(debug=True)
