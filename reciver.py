"""
ZeroRespond receiver â€” verifies signed requests, executes, signs responses.

Wire flow unchanged: TCP, newline-delimited JSON, one request per connection.
What's new: requests MUST be signed; responses ARE signed.

Startup: refuses to bind unless ZR_HMAC_SECRET (or the value named by
--secret-env) is set in the environment.
"""
import argparse
import hashlib
import hmac
import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import time


MAX_CLOCK_SKEW_SECONDS = 30
NONCE_TTL_SECONDS       = MAX_CLOCK_SKEW_SECONDS * 2 + 5


# â”€â”€ Canonical form (must match sender.py exactly) â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
def _canonical(payload: dict) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


def _signing_input(timestamp: int, nonce: str, payload: dict) -> bytes:
    return f"{timestamp}.{nonce}.{_canonical(payload)}".encode("utf-8")


# â”€â”€ Replay guard â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
class ReplayGuard:
    def __init__(self, max_skew: int = MAX_CLOCK_SKEW_SECONDS,
                 ttl: int = NONCE_TTL_SECONDS) -> None:
        self.max_skew = max_skew
        self.ttl      = ttl
        self._seen: dict[str, float] = {}
        self._lock = threading.Lock()

    def check_and_store(self, timestamp: int, nonce: str) -> tuple[bool, str]:
        now = time.time()
        if abs(now - timestamp) > self.max_skew:
            return False, f"timestamp outside Â±{self.max_skew}s"

        with self._lock:
            cutoff = now - self.ttl
            for n in [n for n, exp in self._seen.items() if exp < cutoff]:
                del self._seen[n]
            if nonce in self._seen:
                return False, "replay (nonce already used)"
            self._seen[nonce] = now
            return True, "ok"


# â”€â”€ Signature verify â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
def verify(envelope: dict, secret_key: bytes,
           guard: ReplayGuard) -> tuple[bool, str, dict]:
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

    ok, reason = guard.check_and_store(ts_int, nonce)
    if not ok:
        return False, reason, {}

    return True, "ok", payload


# â”€â”€ Sign outgoing response â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
def sign(payload: dict, secret_key: bytes) -> dict:
    import uuid
    ts    = int(time.time())
    nonce = uuid.uuid4().hex
    sig   = hmac.new(secret_key, _signing_input(ts, nonce, payload), hashlib.sha256).hexdigest()
    return {
        "payload":   payload,
        "timestamp": ts,
        "nonce":     nonce,
        "hmac":      sig,
    }


# â”€â”€ Shell + execute (unchanged) â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
def resolve_shell(target_os: str) -> list[str]:
    os_name = target_os.strip().lower()
    if os_name in ("windows", "win", "powershell", "ps"):
        for ps_exe in ("pwsh", "powershell"):
            found = shutil.which(ps_exe)
            if found:
                return [found, "-NoProfile", "-NonInteractive", "-Command"]
        raise RuntimeError("PowerShell executable not found on this machine.")

    if os_name in ("linux", "unix", "bash", "sh"):
        for sh_exe in ("/bin/bash", "/bin/sh", "bash", "sh"):
            found = (shutil.which(sh_exe) if not os.path.isabs(sh_exe)
                     else (sh_exe if os.path.exists(sh_exe) else None))
            if found:
                return [found, "-c"]
        raise RuntimeError("Linux shell not found on this machine.")

    raise ValueError(f"Unsupported OS choice: '{target_os}'. Use 'linux' or 'windows'.")


def execute_command(command: str, target_os: str, timeout: int = 60) -> dict:
    try:
        shell_prefix = resolve_shell(target_os)
        proc = subprocess.run(
            shell_prefix + [command],
            capture_output=True, text=True, timeout=timeout,
        )
        stdout = proc.stdout.strip()
        stderr = proc.stderr.strip()
        code   = proc.returncode

        if stdout:
            status = f"Completed with exit code {code} (output returned)."
        elif stderr:
            status = f"Completed with no standard output, but reported errors (exit code {code})."
        elif code == 0:
            status = f"Succeeded silently with no output (exit code {code})."
        else:
            status = f"Failed silently with no output (exit code {code})."

        return {
            "ok":         code == 0,
            "returncode": code,
            "stdout":     proc.stdout,
            "stderr":     proc.stderr,
            "status":     status,
        }
    except subprocess.TimeoutExpired:
        return {
            "ok": False, "returncode": -1, "stdout": "",
            "stderr": f"Command timed out after {timeout} seconds.",
            "status": f"Timed out after {timeout}s with no completion output.",
        }
    except Exception as exc:
        return {
            "ok": False, "returncode": -1, "stdout": "",
            "stderr": str(exc),
            "status": f"Execution error before completion: {exc}",
        }


# â”€â”€ Connection handling â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
def send_signed(conn: socket.socket, payload: dict, secret_key: bytes) -> None:
    envelope = sign(payload, secret_key)
    conn.sendall((json.dumps(envelope) + "\n").encode("utf-8"))


def send_unsigned_error(conn: socket.socket, reason: str) -> None:
    """
    Auth failures are unsigned â€” the receiver can't sign a response to a
    caller whose identity it couldn't verify. Format matches the unsigned
    error the sender will show as "Response failed signature verification".
    """
    conn.sendall((json.dumps({
        "ok": False, "returncode": -1, "stdout": "",
        "stderr": reason, "status": f"Rejected: {reason}",
    }) + "\n").encode("utf-8"))


def handle_client(conn: socket.socket, addr, secret_key: bytes,
                  guard: ReplayGuard) -> None:
    print(f"[+] Connected by {addr}")
    with conn:
        buffer = b""
        while True:
            chunk = conn.recv(4096)
            if not chunk:
                break
            buffer += chunk
            while b"\n" in buffer:
                line, buffer = buffer.split(b"\n", 1)
                if not line.strip():
                    continue

                try:
                    envelope = json.loads(line.decode("utf-8"))
                except Exception as exc:
                    send_unsigned_error(conn, f"invalid JSON: {exc}")
                    continue

                ok, reason, req = verify(envelope, secret_key, guard)
                if not ok:
                    print(f"[!] Auth failed from {addr}: {reason}")
                    send_unsigned_error(conn, reason)
                    continue

                cmd       = req.get("command", "")
                target_os = req.get("os", "linux")
                timeout   = int(req.get("timeout", 60))

                if not cmd.strip():
                    send_signed(conn, {
                        "ok": False, "returncode": -1, "stdout": "",
                        "stderr": "Empty command received.",
                        "status": "Rejected: empty command.",
                    }, secret_key)
                    continue

                print(f"[>] [{target_os}] Running: {cmd}")
                result = execute_command(cmd, target_os, timeout=timeout)
                send_signed(conn, result, secret_key)

    print(f"[-] Disconnected {addr}")


def start_server(host: str, port: int, secret_key: bytes) -> None:
    guard = ReplayGuard()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((host, port))
        server.listen(5)
        print(f"[*] Receiver listening on {host}:{port} (HMAC required)")
        while True:
            conn, addr = server.accept()
            t = threading.Thread(
                target=handle_client,
                args=(conn, addr, secret_key, guard),
                daemon=True,
            )
            t.start()


def main() -> int:
    ap = argparse.ArgumentParser(description="ZeroRespond receiver (HMAC-required)")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=5055)
    ap.add_argument("--secret-env", default="ZR_SECRET_WIN_AGENT1",
                    help="name of the env var holding the HMAC secret")
    args = ap.parse_args()

    raw = os.environ.get(args.secret_env)
    if not raw:
        print(f"[!] Refusing to start: env var '{args.secret_env}' is not set.",
              file=sys.stderr)
        print(f"[!] Set it before starting reciver.py, e.g.:",
              file=sys.stderr)
        print(f"    export {args.secret_env}=\"$(python3 -c 'import secrets;print(secrets.token_hex(32))')\"",
              file=sys.stderr)
        return 2

    start_server(args.host, args.port, raw.encode("utf-8"))
    return 0


if __name__ == "__main__":
    sys.exit(main())