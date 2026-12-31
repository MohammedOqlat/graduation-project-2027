from flask import Flask, request, render_template_string

app = Flask(__name__)

@app.get('/search')
def search():
    query = request.args.get('q', '')[:200]
    return render_template_string('<h1>Product search</h1>\n<form method="get"><input name="q" placeholder="Search products"><button>Search</button></form>\n<p>You searched for: {{ query }}</p>', query=query)

if __name__ == '__main__':
    app.run(port=5002)
