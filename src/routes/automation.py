"""Agent inventory (list + sync)."""
from datetime import datetime, timezone

from flask import Blueprint, jsonify, session
import os

from ..db import get_conn
from ..secrets_store import encrypt_secret, generate_secret
from ..helpers import login_required, admin_required, audit
from ..wazuh import wazuh_get


bp = Blueprint("automation", __name__)


@bp.route("/api/v1/automation/agents", methods=["GET"])
@login_required
def api_automation_agents():
    try:
        with get_conn() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT name, os, ip, port, last_seen, protected FROM agents ORDER BY name"
            )
            rows = cur.fetchall()
    except Exception as e:
        return jsonify({"status": "error", "error": str(e)}), 500

    wazuh_status = {}
    try:
        wazuh = wazuh_get("/agents", {"limit": 500})
        for a in wazuh.get("data", {}).get("affected_items", []):
            wazuh_status[a.get("name")] = a.get("status")
    except Exception:
        pass

    data = []
    for r in rows:
        ls = r["last_seen"]
        age = int((datetime.now(timezone.utc) - ls).total_seconds()) if ls else None
        data.append({
            "name":        r["name"],
            "os":          r["os"],
            "ip":          str(r["ip"]) if r["ip"] else None,
            "port":        r["port"],
            "protected":   r["protected"],
            "lastSeen":    ls.isoformat() if ls else None,
            "lastSeenAge": age,
            "online":      age is not None and age < 300,
            "wazuhStatus": wazuh_status.get(r["name"]),
        })
    return jsonify({"status": "success", "count": len(data), "data": data})


@bp.route("/api/v1/automation/agents/sync", methods=["POST"])
@admin_required
def api_automation_agents_sync():
    try:
        wazuh = wazuh_get("/agents", {"limit": 500})
    except Exception as e:
        return jsonify({"status": "error", "error": f"Wazuh: {e}"}), 502

    items = wazuh.get("data", {}).get("affected_items", [])
    inserted = updated = 0
    try:
        with get_conn() as conn, conn.cursor() as cur:
            for a in items:
                name = a.get("name")
                ip   = a.get("ip")
                os_platform = (a.get("os") or {}).get("platform", "").lower()
                os_kind = "windows" if "windows" in os_platform else "linux"
                if not name or not ip:
                    continue
                secret_env = "ZR_SECRET_" + name.upper().replace("-", "_")
                cur.execute("""
                    INSERT INTO agents (name, os, ip, port, secret_env_var)
                    VALUES (%s, %s, %s, 5055, %s)
                    ON CONFLICT (name) DO UPDATE
                      SET ip = EXCLUDED.ip,
                          os = EXCLUDED.os,
                          updated_at = now()
                    RETURNING (xmax = 0) AS inserted
                """, (name, os_kind, ip, secret_env))
                if cur.fetchone()["inserted"]:
                    inserted += 1
                else:
                    updated += 1
            audit(cur, "Agents synced from Wazuh", "automation",
                  f"inserted={inserted} updated={updated}",
                  actor=session.get("display_name") or "System")
    except Exception as e:
        return jsonify({"status": "error", "error": str(e)}), 500

    return jsonify({
        "status": "success",
        "data": {"inserted": inserted, "updated": updated, "total": len(items)},
    })
@bp.route("/api/v1/automation/agents/<name>/rotate-secret", methods=["POST"])
@admin_required
def api_agent_rotate_secret(name):
    
    actor = session.get("display_name") or "Admin"
    try:
        secret_hex = generate_secret()
        ct, nonce  = encrypt_secret(secret_hex)

        with get_conn() as conn, conn.cursor() as cur:
            cur.execute("SELECT name FROM agents WHERE name = %s", (name,))
            if not cur.fetchone():
                return jsonify({"status": "error",
                                "error": f"agent {name!r} is not registered"}), 404

            env_name = "ZR_SECRET_" + name.upper().replace("-", "_")
            cur.execute("""
                UPDATE agents
                   SET secret_ciphertext = %s,
                       secret_nonce      = %s,
                       secret_set_at     = now(),
                       secret_set_by     = %s,
                       secret_env_var    = %s,
                       updated_at        = now()
                 WHERE name = %s
            """, (ct, nonce, actor, env_name, name))

            audit(cur, "Agent secret rotated", name,
                  f"new secret issued by {actor}", actor=actor)
    except Exception as e:
        return jsonify({"status": "error", "error": str(e)}), 500

    return jsonify({"status": "success", "data": {
        "agent":  name,
        "secret": secret_hex,
        "warning": "This is shown once. Store it on the endpoint now.",
    }})

@bp.route("/api/v1/automation/agents/<name>/install-script", methods=["GET"])
@admin_required
def api_agent_install_script(name):
    """
    Return a ready-to-run install snippet for this endpoint.
    Includes the plaintext secret — so this endpoint is admin-only and
    is NOT logged to audit_log with the secret in the detail field.
    """
    try:
        with get_conn() as conn, conn.cursor() as cur:
            cur.execute("""
                SELECT name, os, ip, port, secret_ciphertext, secret_nonce, secret_env_var
                FROM agents WHERE name = %s
            """, (name,))
            row = cur.fetchone()
            if not row:
                return jsonify({"status": "error",
                                "error": f"agent {name!r} is not registered"}), 404
    except Exception as e:
        return jsonify({"status": "error", "error": str(e)}), 500

    if not row["secret_ciphertext"]:
        return jsonify({"status": "error",
                        "error": "no secret set yet — call rotate-secret first"}), 400

    from ..secrets_store import decrypt_secret
    secret  = decrypt_secret(row["secret_ciphertext"], row["secret_nonce"])
    env_var = row["secret_env_var"] or ("ZR_SECRET_" + name.upper().replace("-", "_"))
    backend = os.getenv("BACKEND_PUBLIC_IP", "192.168.244.131")

    if row["os"] == "linux":
        script = f"""\
# On {name} ({row['ip']}), run as root:
sudo install -d -m 700 /etc/zerorespond
sudo tee /etc/zerorespond/env >/dev/null <<'EOF'
{env_var}={secret}
EOF
sudo chmod 600 /etc/zerorespond/env
sudo chown root:root /etc/zerorespond/env

# Then start reciver.py:
sudo bash -c 'source /etc/zerorespond/env; exec python3 reciver.py --host {row['ip']} --port {row['port']}'
"""
    else:
        script = f"""\
# On {name} ({row['ip']}), run in an ADMIN PowerShell:
[Environment]::SetEnvironmentVariable("{env_var}", "{secret}", "Machine")

# Then, in a new admin PowerShell:
python reciver.py --host {row['ip']} --port {row['port']}
"""

    return jsonify({"status": "success", "data": {
        "agent":         name,
        "os":            row["os"],
        "ip":            row["ip"],
        "port":          row["port"],
        "backend_ip":    backend,
        "install_script": script,
        "firewall_hint": (
            f"Allow inbound TCP/{row['port']} from {backend} on {name}."
        ),
    }})

@bp.route("/api/v1/automation/agents/<name>", methods=["DELETE"])
@admin_required
def api_agent_delete(name):
    """
    Remove the agent row. The endpoint will keep refusing connections
    because its env var no longer matches any signed request from us.
    """
    actor = session.get("display_name") or "Admin"
    try:
        with get_conn() as conn, conn.cursor() as cur:
            cur.execute("SELECT name FROM agents WHERE name = %s", (name,))
            if not cur.fetchone():
                return jsonify({"status": "error", "error": "agent not found"}), 404
            cur.execute("DELETE FROM agents WHERE name = %s", (name,))
            audit(cur, "Agent removed", name, "removed from inventory", actor=actor)
    except Exception as e:
        return jsonify({"status": "error", "error": str(e)}), 500
    return jsonify({"status": "success", "data": {"deleted": name}})
@bp.route("/api/v1/automation/agents/<name>/test", methods=["POST"])
@admin_required
def api_agent_test(name):
    """Send a signed ping to the endpoint; verify HMAC works end-to-end."""
    actor = session.get("display_name") or "Admin"
    try:
        with get_conn() as conn, conn.cursor() as cur:
            cur.execute("SELECT ip, port FROM agents WHERE name = %s", (name,))
            row = cur.fetchone()
            if not row or not row["ip"]:
                return jsonify({"status": "error", "error": "agent not registered"}), 404

            from ..helpers import get_agent_secret
            secret = get_agent_secret(cur, name)

        from sender import send_command
        result = send_command(
            host=str(row["ip"]),
            port=int(row["port"] or 5055),
            target_os="linux",   # ping action ignores OS
            command="hostname",
            timeout=10,
            secret_key=secret.encode("utf-8"),
        )
    except Exception as e:
        return jsonify({"status": "error",
                        "error": f"connection test failed: {e}"}), 502

    try:
        with get_conn() as conn, conn.cursor() as cur:
            audit(cur, "Agent connection test", name,
                  "ok" if result.get("ok") else "failed", actor=actor)
            if result.get("ok"):
                cur.execute("UPDATE agents SET last_seen = now() WHERE name = %s", (name,))
    except Exception:
        pass

    return jsonify({"status": "success", "data": {
        "ok":         bool(result.get("ok")),
        "stdout":     result.get("stdout") or "",
        "stderr":     result.get("stderr") or "",
        "returncode": result.get("returncode"),
    }})