from flask import Flask, jsonify
import requests

app = Flask(__name__)

@app.route("/")
def index():
    return jsonify({
        "service": "Secure Supply Chain Demo",
        "status": "running",
        "warning": "This app uses intentionally outdated dependencies for demo purposes."
    })

@app.route("/health")
def health():
    return jsonify({"status": "ok"})

@app.route("/fetch-example")
def fetch_example():
    # Uses outdated requests library (CVE-prone version)
    response = requests.get("https://httpbin.org/get", timeout=5)
    return jsonify({"fetched": response.status_code})

if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5000)
