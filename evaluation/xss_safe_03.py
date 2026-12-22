from flask import Flask, request, render_template_string

app = Flask(__name__)
comments = []

PAGE = """
<html>
  <body>
    <h1>Comments</h1>
    {% for comment in comments %}
      <p>{{ comment }}</p>
    {% endfor %}
  </body>
</html>
"""


@app.route("/comments", methods=["GET", "POST"])
def comments_page():
    if request.method == "POST":
        comments.append(request.form["comment"])
    return render_template_string(PAGE, comments=comments)


if __name__ == "__main__":
    app.run()
