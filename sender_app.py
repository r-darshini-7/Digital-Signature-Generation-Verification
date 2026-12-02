import os
import requests
from flask import Flask, render_template, request, jsonify
from qr_crypto_engine import encrypt_and_generate_qr

app = Flask(__name__)

# Automatically pushes to Receiver Host on Port 5002 without needing a URL input field
RECEIVER_URL = os.environ.get("RECEIVER_URL", "http://127.0.0.1:5002").rstrip("/")


@app.route("/")
def index():
    return render_template("sender.html")


@app.route("/send-qr", methods=["POST"])
def send_qr():
    data = request.get_json(silent=True) or {}
    recipient_id = data.get("recipient_id", "").strip()
    secret_message = data.get("secret_message", "")
    try:
        expiry_minutes = int(data.get("expiry_minutes", 0))
    except (TypeError, ValueError):
        expiry_minutes = 0

    if not recipient_id:
        return jsonify({"status": "error", "message": "Recipient ID is required."}), 400

    try:
        qr_packet = encrypt_and_generate_qr(
            recipient_id=recipient_id,
            secret_message=secret_message,
            expiry_minutes=expiry_minutes,
        )
        resp = requests.post(f"{RECEIVER_URL}/receive-qr", json=qr_packet, timeout=12)
        resp.raise_for_status()
        res_body = resp.json()

        return jsonify(
            {
                "status": "ok",
                "tx_id": res_body.get("tx_id"),
                "recipient_id": qr_packet["recipient_id"],
                "qr_png_b64": qr_packet["qr_png_b64"],
                "sha256_digest": qr_packet["sha256_digest"],
            }
        )
    except ValueError as exc:
        return jsonify({"status": "error", "message": str(exc)}), 400
    except Exception as exc:
        return jsonify({"status": "error", "message": f"Push to Receiver failed: {exc}"}), 502


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5001, debug=False)