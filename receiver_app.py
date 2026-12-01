import io
import uuid
import hashlib
from datetime import datetime
from flask import Flask, render_template, request, jsonify, send_file
from crypto_engine import generate_rsa_keypair, decrypt_and_verify_package

app = Flask(__name__)

RECEIVER_KEYS = {}
RECEIVER_KEYS["private_pem"], RECEIVER_KEYS["public_pem"] = generate_rsa_keypair()

transmissions = {}


def key_fingerprint(pem_str: str) -> str:
    """Normalizes PEM whitespace and computes a SHA-256 key fingerprint."""
    normalized = "\n".join(line.strip() for line in pem_str.strip().splitlines() if line.strip())
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


@app.route("/")
def index():
    return render_template(
        "receiver.html",
        receiver_public_key=RECEIVER_KEYS["public_pem"],
        receiver_private_key=RECEIVER_KEYS["private_pem"],
        receiver_fingerprint=key_fingerprint(RECEIVER_KEYS["public_pem"])[:24]
    )


@app.route("/active-public-key")
def active_public_key():
    """Exposes the Receiver's Public Key for automatic key discovery."""
    return jsonify({
        "found": True,
        "public_key": RECEIVER_KEYS["public_pem"],
        "fingerprint": key_fingerprint(RECEIVER_KEYS["public_pem"])[:24]
    })


@app.route("/regenerate-keys", methods=["POST"])
def regenerate_keys():
    priv, pub = generate_rsa_keypair()
    RECEIVER_KEYS["private_pem"] = priv
    RECEIVER_KEYS["public_pem"] = pub
    return jsonify({
        "success": True,
        "public_key": pub,
        "private_key": priv,
        "fingerprint": key_fingerprint(pub)[:24]
    })


@app.route("/receive", methods=["POST"])
def receive():
    data = request.get_json(silent=True) or {}
    receiver_pub = data.get("receiver_public_key", "").strip()
    sender_pub = data.get("sender_public_key", "").strip()

    if not receiver_pub or not sender_pub or not data.get("signature_b64"):
        return jsonify({"success": False, "error": "Missing cryptographic keys or signature."}), 400

    tx_id = uuid.uuid4().hex
    transmissions[tx_id] = {
        "id": tx_id,
        "receiver_fp": key_fingerprint(receiver_pub),
        "sender_fp": key_fingerprint(sender_pub)[:24],
        "sender_public_key": sender_pub,
        "payload_type": data.get("payload_type", "text"),
        "filename": data.get("filename", "message.txt"),
        "sha256_hash": data.get("sha256_hash", ""),
        "signature_b64": data.get("signature_b64", ""),
        "encrypted_key_b64": data.get("encrypted_key_b64", ""),
        "nonce_b64": data.get("nonce_b64", ""),
        "ciphertext_b64": data.get("ciphertext_b64", ""),
        "status": "pending",
        "timestamp": datetime.now().strftime("%I:%M %p")
    }
    return jsonify({"success": True, "id": tx_id})


@app.route("/inbox")
def inbox():
    current_fp = key_fingerprint(RECEIVER_KEYS["public_pem"])

    pending = [
        {
            "id": tx["id"],
            "filename": tx["filename"],
            "sender_fp": tx["sender_fp"],
            "timestamp": tx["timestamp"]
        }
        for tx in transmissions.values()
        if tx["receiver_fp"] == current_fp and tx["status"] == "pending"
    ]

    accepted = [
        {
            "id": tx["id"],
            "filename": tx["filename"],
            "sender_fp": tx["sender_fp"],
            "timestamp": tx["timestamp"],
            "sha256_hash": tx["sha256_hash"],
            "signature_b64": tx["signature_b64"],
            "sender_public_key": tx["sender_public_key"]
        }
        for tx in transmissions.values()
        if tx["receiver_fp"] == current_fp and tx["status"] == "accepted"
    ]

    return jsonify({"pending": pending, "accepted": accepted})


@app.route("/transmission/<tx_id>/<action>", methods=["POST"])
def update_transmission(tx_id, action):
    tx = transmissions.get(tx_id)
    if not tx:
        return jsonify({"success": False, "error": "Transmission not found."}), 404

    if action == "accept":
        tx["status"] = "accepted"
    elif action == "reject":
        tx["status"] = "rejected"
    return jsonify({"success": True})


@app.route("/verify/<tx_id>", methods=["POST"])
def verify(tx_id):
    tx = transmissions.get(tx_id)
    if not tx:
        return jsonify({"error": "Transmission not found."}), 404

    body = request.get_json(silent=True) or {}
    simulate_tamper = body.get("simulate_tamper", False)
    provided_sender_key = body.get("sender_public_key", "").strip() or tx["sender_public_key"]

    try:
        outcome = decrypt_and_verify_package(
            encrypted_key_b64=tx["encrypted_key_b64"],
            nonce_b64=tx["nonce_b64"],
            ciphertext_b64=tx["ciphertext_b64"],
            signature_b64=tx["signature_b64"],
            receiver_private_pem=RECEIVER_KEYS["private_pem"],
            sender_public_pem=provided_sender_key,
            simulate_tamper=simulate_tamper
        )

        recovered_bytes = outcome["recovered_bytes"]
        if tx["payload_type"] == "text":
            content_display = recovered_bytes.decode("utf-8", errors="replace")
        else:
            content_display = f"Verified Document: {tx['filename']} ({len(recovered_bytes)} bytes)"

        return jsonify({
            "valid": outcome["valid"],
            "content": content_display,
            "original_hash": tx["sha256_hash"],
            "recomputed_hash": outcome["recomputed_hash"]
        })
    except Exception as e:
        return jsonify({
            "valid": False,
            "content": "Decryption or Key Parsing Failed: Verify that the Receiver Private Key and Sender Public Key are valid.",
            "original_hash": tx["sha256_hash"],
            "recomputed_hash": "N/A",
            "error": str(e)
        }), 400


@app.route("/download/<tx_id>")
def download_verified_file(tx_id):
    tx = transmissions.get(tx_id)
    if not tx:
        return jsonify({"error": "Transmission not found."}), 404

    outcome = decrypt_and_verify_package(
        encrypted_key_b64=tx["encrypted_key_b64"],
        nonce_b64=tx["nonce_b64"],
        ciphertext_b64=tx["ciphertext_b64"],
        signature_b64=tx["signature_b64"],
        receiver_private_pem=RECEIVER_KEYS["private_pem"],
        sender_public_pem=tx["sender_public_key"],
        simulate_tamper=False
    )

    if not outcome["valid"]:
        return jsonify({"error": "Refused download: Digital signature verification failed."}), 403

    return send_file(
        io.BytesIO(outcome["recovered_bytes"]),
        as_attachment=True,
        download_name=tx["filename"]
    )


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5002, debug=True)