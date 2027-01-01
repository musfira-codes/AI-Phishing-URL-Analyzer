from flask import Flask, render_template, request, jsonify
from analyzer import analyze_input

app = Flask(__name__)


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/analyze", methods=["POST"])
def api_analyze():
    data = request.get_json() or {}
    content = data.get("content", "").strip()
    input_type = data.get("type", "url")

    if not content:
        return jsonify({"error": "Please enter a URL or email text to analyze."}), 400

    result = analyze_input(content, input_type)
    return jsonify(result)


if __name__ == "__main__":
    app.run(debug=True, port=5001)
