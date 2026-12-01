import os
import requests
from flask import Flask, render_template, request, jsonify
from crypto_engine import generate_rsa_keypair, sign_and_encrypt_package

app = Flask(__name__)

# Local testing: "http://127.0.0.1:5002"
# Cross-network testing (Cloudflare): paste your active https://....trycloudflare.com URL
RECEIVER_URL = os.environ.get("RECEIVER_URL", "http://127.0.0.1:5002").rstrip("/")

SENDER_KEYS = {}
SENDER_KEYS["private_pem"], SENDER_KEYS["public_pem"] = generate_rsa_keypair()


@app.route("/")
def index():
    return render_template(
        "sender.html",
        sender_public_key=SENDER_KEYS["public_pem"],
        sender_private_key=SENDER_KEYS["private_pem"]
    )


@app.route("/regenerate-keys", methods=["POST"])
def regenerate_keys():
    priv, pub = generate_rsa_keypair()
    SENDER_KEYS["private_pem"] = priv
    SENDER_KEYS["public_pem"] = pub
    return jsonify({
        "success": True,
        "public_key": pub,
        "private_key": priv
    })


@app.route("/fetch-active-receiver-key")
def fetch_active_receiver_key():
    """Fetches the currently active Receiver's Public Key from the Receiver node."""
    try:
        res = requests.get(f"{RECEIVER_URL}/active-public-key", timeout=8)
        if res.status_code == 200:
            return jsonify(res.json())
    except Exception:
        pass
    return jsonify({"found": False})


@app.route("/sign-and-send", methods=["POST"])
def sign_and_send():
    receiver_public_pem = request.form.get("receiver_public_key", "").strip()
    message = request.form.get("message", "")
    doc_file = request.files.get("document")

    if not receiver_public_pem or "BEGIN PUBLIC KEY" not in receiver_public_pem:
        return jsonify({
            "success": False,
            "error": "Valid Receiver Public Key (PEM format) is required."
        }), 400

    if not message and (not doc_file or doc_file.filename == ""):
        return jsonify({
            "success": False,
            "error": "Enter a message or attach a document to sign."
        }), 400

    try:
        if doc_file and doc_file.filename != "":
            raw_bytes = doc_file.read()
            payload_type = "file"
            filename = doc_file.filename
        else:
            raw_bytes = message.encode("utf-8")
            payload_type = "text"
            filename = "message.txt"

        # 1. Sign with Sender's Private Key & Encrypt with Receiver's Public Key
        crypto_bundle = sign_and_encrypt_package(
            raw_bytes=raw_bytes,
            sender_private_pem=SENDER_KEYS["private_pem"],
            receiver_public_pem=receiver_public_pem
        )

        # 2. Push to Receiver node addressed by Receiver's Public Key
        push_res = requests.post(
            f"{RECEIVER_URL}/receive",
            json={
                "receiver_public_key": receiver_public_pem,
                "sender_public_key": SENDER_KEYS["public_pem"],
                "payload_type": payload_type,
                "filename": filename,
                **crypto_bundle
            },
            timeout=15
        )

        if push_res.status_code == 200:
            return jsonify({
                "success": True,
                "sha256_hash": crypto_bundle["sha256_hash"],
                "signature_b64": crypto_bundle["signature_b64"]
            })

        return jsonify({
            "success": False,
            "error": f"Receiver responded with status {push_res.status_code}: {push_res.text}"
        }), 502

    except requests.exceptions.ConnectionError:
        return jsonify({
            "success": False,
            "error": f"Cannot reach receiver at {RECEIVER_URL}. Ensure receiver_app.py (and Cloudflare tunnel, if remote) is running."
        }), 503
    except ValueError as ve:
        return jsonify({"success": False, "error": f"Invalid Public Key: {str(ve)}"}), 400
    except Exception as e:
        return jsonify({"success": False, "error": f"Cryptographic error: {str(e)}"}), 500


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5001, debug=True)