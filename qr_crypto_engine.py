import os
import io
import json
import time
import base64
import hashlib
import qrcode
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag


def derive_recipient_key(recipient_id: str, salt: bytes) -> bytes:
    """Derives a 256-bit AES key from the normalized Recipient ID + salt using PBKDF2-HMAC-SHA256."""
    normalized_id = recipient_id.strip().upper().encode("utf-8")
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=100_000,
    )
    return kdf.derive(normalized_id)


def encrypt_and_generate_qr(
    recipient_id: str,
    secret_message: str,
    expiry_minutes: int = 0,
) -> dict:
    """
    1. Derives a 256-bit AES key from Recipient ID + random 16-byte salt.
    2. Encrypts the JSON envelope (message + timestamps) using AES-256-GCM.
    3. Encodes into 'SQR1:<base64>' and builds a scannable QR PNG image.
    """
    clean_id = (recipient_id or "").strip().upper()
    if not clean_id:
        raise ValueError("Recipient ID is required.")
    if not (secret_message or "").strip():
        raise ValueError("Secret message cannot be empty.")

    now_ts = int(time.time())
    expires_at = now_ts + (expiry_minutes * 60) if expiry_minutes > 0 else 0

    envelope = {
        "recipient_id": clean_id,
        "msg": secret_message,
        "created_at": now_ts,
        "expires_at": expires_at,
    }
    plaintext_bytes = json.dumps(envelope, separators=(",", ":")).encode("utf-8")

    salt = os.urandom(16)
    nonce = os.urandom(12)
    aes_key = derive_recipient_key(clean_id, salt)

    ciphertext = AESGCM(aes_key).encrypt(nonce, plaintext_bytes, clean_id.encode("utf-8"))
    packed_bytes = salt + nonce + ciphertext
    qr_payload = "SQR1:" + base64.urlsafe_b64encode(packed_bytes).decode("ascii")

    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=10,
        border=4,
    )
    qr.add_data(qr_payload)
    qr.make(fit=True)

    img = qr.make_image(fill_color="#0f172a", back_color="#ffffff")
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    qr_png_b64 = base64.b64encode(buf.getvalue()).decode("ascii")

    return {
        "recipient_id": clean_id,
        "qr_payload": qr_payload,
        "qr_png_b64": qr_png_b64,
        "sha256_digest": hashlib.sha256(plaintext_bytes).hexdigest(),
        "expires_at": expires_at,
    }


def decrypt_received_qr(qr_payload: str, recipient_id: str) -> dict:
    """
    1. Validates the 'SQR1:' prefix and unpacks salt, nonce, and ciphertext.
    2. Re-derives the AES-256 key from the Receiver's entered Recipient ID.
    3. Verifies the GCM authentication tag and self-destruct expiration timestamp.
    """
    clean_id = (recipient_id or "").strip().upper()
    raw = (qr_payload or "").strip()

    if not clean_id:
        raise ValueError("Recipient ID is required to unlock this QR.")
    if not raw.startswith("SQR1:"):
        raise ValueError("Invalid encrypted QR format (missing SQR1 header).")

    try:
        packed_bytes = base64.urlsafe_b64decode(raw[5:].encode("ascii"))
    except Exception:
        raise ValueError("Corrupted Base64 QR payload.")

    if len(packed_bytes) < 44:
        raise ValueError("Truncated encrypted QR packet.")

    salt = packed_bytes[:16]
    nonce = packed_bytes[16:28]
    ciphertext = packed_bytes[28:]

    aes_key = derive_recipient_key(clean_id, salt)

    try:
        plaintext_bytes = AESGCM(aes_key).decrypt(nonce, ciphertext, clean_id.encode("utf-8"))
    except InvalidTag:
        raise ValueError("Decryption failed: Recipient ID mismatch or QR payload tampered.")

    envelope = json.loads(plaintext_bytes.decode("utf-8"))
    expires_at = envelope.get("expires_at", 0)
    if expires_at and int(time.time()) > expires_at:
        raise ValueError("This QR message has expired and self-destructed.")

    return {
        "message": envelope["msg"],
        "recipient_id": clean_id,
        "created_at": envelope.get("created_at", 0),
        "expires_at": expires_at,
        "sha256_digest": hashlib.sha256(plaintext_bytes).hexdigest(),
    }