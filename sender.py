import hashlib
import hmac
import json
import os
import socket
import time
import uuid

def _canonical(payload: dict) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


def _signing_input(timestamp: int, nonce: str, payload: dict) -> bytes:
    return f"{timestamp}.{nonce}.{_canonical(payload)}".encode("utf-8")


def sign(payload: dict, secret_key: bytes) -> dict:
    """Wrap payload in a signed envelope."""
    ts    = int(time.time())
    nonce = uuid.uuid4().hex
    sig   = hmac.new(secret_key, _signing_input(ts, nonce, payload), hashlib.sha256).hexdigest()
    return {
        "payload":   payload,
        "timestamp": ts,
        "nonce":     nonce,
        "hmac":      sig,
    }


def verify(envelope: dict, secret_key: bytes) -> tuple[bool, str, dict]:
    """Verify a signed envelope. Returns (ok, reason, payload)."""
    if not isinstance(envelope, dict):
        return False, "invalid envelope", {}

    payload   = envelope.get("payload")
    timestamp = envelope.get("timestamp")
    nonce     = envelope.get("nonce")
    provided  = envelope.get("hmac")

    if not isinstance(payload, dict) or not isinstance(nonce, str) or not nonce:
        return False, "missing fields", {}
    if not isinstance(provided, str) or not provided:
        return False, "missing hmac", {}

    try:
        ts_int = int(timestamp)
    except (TypeError, ValueError):
        return False, "bad timestamp", {}

    expected = hmac.new(
        secret_key,
        _signing_input(ts_int, nonce, payload),
        hashlib.sha256,
    ).hexdigest()

    if not hmac.compare_digest(expected, provided):
        return False, "invalid hmac", {}

    return True, "ok", payload

def send_command(
    host: str,
    port: int,
    target_os: str,
    command: str,
    timeout: int = 65,
    secret_key: bytes = b"",
) -> dict:
    """
    Sign {os, command, timeout}, send to reciver.py, verify the signed
    response, and return the response payload.

    secret_key is the plaintext 32-byte HMAC secret for this agent.
    Callers get it from get_agent_secret(); the CLI prompts for it.
    """
    if not secret_key:
        raise RuntimeError(
            "send_command: secret_key is empty — refusing to send unauthenticated commands"
        )

    payload  = {"os": target_os, "command": command, "timeout": timeout}
    envelope = sign(payload, secret_key)

    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall((json.dumps(envelope) + "\n").encode("utf-8"))
        buffer = b""
        while b"\n" not in buffer:
            chunk = sock.recv(4096)
            if not chunk:
                raise ConnectionError(
                    "Receiver closed connection before a full response arrived."
                )
            buffer += chunk
        line, _ = buffer.split(b"\n", 1)

    response = json.loads(line.decode("utf-8"))
    ok, reason, resp_payload = verify(response, secret_key)
    if not ok:
        raise ConnectionError(
            f"Response failed signature verification: {reason}. "
            f"The response was tampered with, or the endpoint's secret "
            f"differs from the one you passed."
        )
    return resp_payload

def print_result(result: dict) -> None:
    stdout = result.get("stdout", "")
    stderr = result.get("stderr", "")
    status = result.get("status", "Unknown status")

    print("\n--- Result ---")
    print(f"Status : {status}")
    print(f"Output :\n{stdout.rstrip()}" if stdout.strip() else "Output : <none>")
    if stderr.strip():
        print(f"Errors :\n{stderr.rstrip()}")
    print("--------------\n")


def main() -> None:
    import getpass
    host = input("Receiver IP/hostname [127.0.0.1]: ").strip() or "127.0.0.1"
    port = int(input("Receiver port [5055]: ").strip() or "5055")
    secret_hex = getpass.getpass(
        "HMAC secret (hex, hidden — paste from `rotate-secret` output): "
    ).strip()
    try:
        secret_key = bytes.fromhex(secret_hex)
        if len(secret_key) != 32:
            raise ValueError("must be 32 bytes")
    except ValueError as e:
        print(f"[!] Secret must be 64 hex chars (32 bytes): {e}")
        return

    while True:
        target_os = input("Choose OS (linux / windows) or 'quit': ").strip().lower()
        if target_os in ("quit", "exit", "q"):
            break
        if target_os not in ("linux", "windows"):
            print("Please enter 'linux' or 'windows'.")
            continue
        command = input(f"Command ({target_os}): ").strip()
        if not command:
            print("Command cannot be empty.")
            continue
        try:
            res = send_command(host, port, target_os, command, secret_key=secret_key)
            print_result(res)
        except Exception as exc:
            print(f"[!] {exc}\n")


if __name__ == "__main__":
    main()