import uuid
from datetime import datetime
from flask import Flask, render_template, request, jsonify
from qr_crypto_engine import decrypt_received_qr

app = Flask(__name__)

# In-memory inbox of received encrypted QR packets
QR_INBOX = {}


@app.route("/")
def index():
    return render_template("receiver.html")


@app.route("/receive-qr", methods=["POST"])
def receive_qr():
    data = request.get_json(silent=True) or {}
    if not data.get("qr_payload") or not data.get("recipient_id"):
        return jsonify({"status": "error", "message": "Invalid QR transmission packet"}), 400

    tx_id = uuid.uuid4().hex[:6].upper()
    QR_INBOX[tx_id] = {
        "tx_id": tx_id,
        "recipient_id": data["recipient_id"].strip().upper(),
        "qr_payload": data["qr_payload"],
        "qr_png_b64": data.get("qr_png_b64", ""),
        "sha256_digest": data.get("sha256_digest", ""),
        "expires_at": data.get("expires_at", 0),
        "timestamp": datetime.now().strftime("%I:%M %p"),
    }
    return jsonify({"status": "ok", "tx_id": tx_id})


@app.route("/api/inbox", methods=["GET"])
def api_inbox():
    entered_id = (request.args.get("recipient_id") or "").strip().upper()
    # Strict local isolation: never show messages when Recipient ID is blank
    if not entered_id:
        return jsonify({"items": []})

    items = [
        item
        for item in reversed(list(QR_INBOX.values()))
        if item["recipient_id"] == entered_id
    ]
    return jsonify({"items": items})


@app.route("/api/decrypt-item/<tx_id>", methods=["POST"])
def api_decrypt_item(tx_id):
    item = QR_INBOX.get(tx_id)
    if not item:
        return jsonify({"status": "error", "message": "QR item not found"}), 404

    data = request.get_json(silent=True) or {}
    entered_id = (data.get("recipient_id") or "").strip().upper()

    if not entered_id or entered_id != item["recipient_id"]:
        return jsonify({"status": "error", "message": "Recipient ID does not match this QR packet."}), 403

    try:
        result = decrypt_received_qr(
            qr_payload=item["qr_payload"],
            recipient_id=entered_id,
        )
        return jsonify({"status": "ok", **result})
    except ValueError as exc:
        return jsonify({"status": "error", "message": str(exc)}), 400


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5002, debug=False)