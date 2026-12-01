import os
import base64
import hashlib
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidSignature


def generate_rsa_keypair():
    """Generates a standard RSA-2048 Private Key (PKCS#8) and Public Key (X.509 SPKI)."""
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    ).decode("utf-8")

    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("utf-8")

    return private_pem, public_pem


def compute_sha256(data_bytes: bytes) -> str:
    """Computes the SHA-256 cryptographic hash digest in hexadecimal format."""
    return hashlib.sha256(data_bytes).hexdigest()


def sign_and_encrypt_package(
    raw_bytes: bytes,
    sender_private_pem: str,
    receiver_public_pem: str
) -> dict:
    """
    Standard Digital Signature + Hybrid Encryption Pipeline:
    1. Computes H = SHA-256(M).
    2. Signs raw_bytes (hashing internally with SHA-256) using Sender's Private Key (RSA-PSS).
    3. Encrypts raw_bytes using a random AES-256-GCM session key + 96-bit nonce.
    4. Encrypts the AES session key using Receiver's Public Key (RSA-OAEP + SHA-256).
    """
    sha256_digest = compute_sha256(raw_bytes)

    # Step 1: Digital Signature with Sender's Private Key (RSA-PSS)
    sender_priv = serialization.load_pem_private_key(
        sender_private_pem.encode("utf-8"),
        password=None
    )
    signature = sender_priv.sign(
        raw_bytes,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )

    # Step 2: Hybrid Encryption with Receiver's Public Key (AES-256-GCM + RSA-OAEP)
    aes_key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    ciphertext = AESGCM(aes_key).encrypt(nonce, raw_bytes, None)

    receiver_pub = serialization.load_pem_public_key(
        receiver_public_pem.encode("utf-8")
    )
    encrypted_aes_key = receiver_pub.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    return {
        "sha256_hash": sha256_digest,
        "signature_b64": base64.b64encode(signature).decode("utf-8"),
        "encrypted_key_b64": base64.b64encode(encrypted_aes_key).decode("utf-8"),
        "nonce_b64": base64.b64encode(nonce).decode("utf-8"),
        "ciphertext_b64": base64.b64encode(ciphertext).decode("utf-8")
    }


def decrypt_and_verify_package(
    encrypted_key_b64: str,
    nonce_b64: str,
    ciphertext_b64: str,
    signature_b64: str,
    receiver_private_pem: str,
    sender_public_pem: str,
    simulate_tamper: bool = False
) -> dict:
    """
    Standard Decryption + Digital Signature Verification Pipeline:
    1. Decrypts the AES session key using Receiver's Private Key (RSA-OAEP).
    2. Decrypts ciphertext using AES-256-GCM to recover plaintext M'.
    3. (Optional demo mode) Alters M' to simulate tampering.
    4. Recomputes H' = SHA-256(M') and verifies Signature using Sender's Public Key (RSA-PSS).
    """
    receiver_priv = serialization.load_pem_private_key(
        receiver_private_pem.encode("utf-8"),
        password=None
    )
    encrypted_aes_key = base64.b64decode(encrypted_key_b64.encode("utf-8"))
    nonce = base64.b64decode(nonce_b64.encode("utf-8"))
    ciphertext = base64.b64decode(ciphertext_b64.encode("utf-8"))

    # Step 1: Recover AES session key with Receiver's Private Key
    aes_key = receiver_priv.decrypt(
        encrypted_aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    # Step 2: Decrypt payload
    recovered_bytes = AESGCM(aes_key).decrypt(nonce, ciphertext, None)

    if simulate_tamper:
        recovered_bytes = recovered_bytes + b" [ALTERED]"

    recomputed_hash = compute_sha256(recovered_bytes)

    # Step 3: Verify Digital Signature using Sender's Public Key
    sender_pub = serialization.load_pem_public_key(
        sender_public_pem.encode("utf-8")
    )
    signature = base64.b64decode(signature_b64.encode("utf-8"))

    try:
        sender_pub.verify(
            signature,
            recovered_bytes,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        is_valid = True
    except (InvalidSignature, Exception):
        is_valid = False

    return {
        "valid": is_valid,
        "recovered_bytes": recovered_bytes,
        "recomputed_hash": recomputed_hash
    }