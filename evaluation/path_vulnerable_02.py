from flask import Flask, request

app = Flask(__name__)


@app.route("/report")
def show_report():
    report_name = request.args.get("name", "summary.txt")
    with open("reports/" + report_name) as f:
        content = f.read()
    return content


@app.route("/health")
def health():
    return "ok"


if __name__ == "__main__":
    app.run()
