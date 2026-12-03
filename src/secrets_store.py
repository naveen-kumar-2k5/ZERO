import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def _master_key() -> bytes:
    raw = os.environ.get("MASTER_KEY")
    if not raw:
        raise RuntimeError(
            "MASTER_KEY is not set. Generate one with:\n"
            "  python3 -c 'import secrets; print(secrets.token_hex(32))'\n"
            "and export it before starting the backend."
        )
    try:
        key = bytes.fromhex(raw)
    except ValueError:
        raise RuntimeError("MASTER_KEY must be hex-encoded (64 hex chars for 32 bytes)")
    if len(key) != 32:
        raise RuntimeError(
            f"MASTER_KEY must be 32 bytes (64 hex chars); got {len(key)} bytes"
        )
    return key


def generate_secret() -> str:
    """New 32-byte HMAC secret, hex-encoded (64 hex chars)."""
    return os.urandom(32).hex()


def encrypt_secret(plaintext: str) -> tuple[bytes, bytes]:
    """Return (ciphertext, nonce). Store both; you need both to decrypt."""
    nonce = os.urandom(12)                 # 96-bit nonce, unique per encryption
    ct = AESGCM(_master_key()).encrypt(nonce, plaintext.encode("utf-8"), b"")
    return ct, nonce


def decrypt_secret(ciphertext: bytes, nonce: bytes) -> str:
    """Reverse of encrypt_secret. Raises on tamper or wrong key."""
    pt = AESGCM(_master_key()).decrypt(bytes(nonce), bytes(ciphertext), b"")
    return pt.decode("utf-8")