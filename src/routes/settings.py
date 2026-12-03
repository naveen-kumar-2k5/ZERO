"""Settings + user management."""
import psycopg2.errors
from flask import Blueprint, jsonify, request, session

from ..db import get_conn
from ..helpers import login_required, admin_required, audit
from ..security import hash_password

bp = Blueprint("settings", __name__)


# ── Settings ─────────────────────────────────────────────────────────────
def _get_settings(cur):
    cur.execute("SELECT * FROM settings WHERE id = 1")
    row = cur.fetchone()
    if not row:
        cur.execute("INSERT INTO settings (id) VALUES (1) RETURNING *")
        row = cur.fetchone()

    def get_val(key, default=None):
        try:
            return row[key]
        except (KeyError, TypeError):
            return default

    raw_pass = get_val("notify_smtp_pass") or ""
    has_pass = bool(str(raw_pass).strip())

    return {
        "orgName":   get_val("org_name"),
        "orgType":   get_val("org_type"),
        "city":      get_val("city"),
        "state":     get_val("state"),
        "dpoName":   get_val("dpo_name"),
        "dpoEmail":  get_val("dpo_email"),
        "dpoPhone":  get_val("dpo_phone"),
        "dpdpId":    get_val("dpdp_id") or "",
        "autoreport": get_val("autoreport"),

        # Notifications — channel is the primary switch
        "notifyChannel":         get_val("notify_channel") or "none",
        "notifyWebhookUrl":      get_val("notify_webhook_url") or "",
        "notifyMinSeverity":     get_val("notify_min_severity") or "high",
        "notifyEscalateAfterMin": get_val("notify_escalate_after_min")
                                 if get_val("notify_escalate_after_min") is not None else 30,

        # SMTP / Gmail
        "notifySmtpHost":  get_val("notify_smtp_host") or "",
        "notifySmtpPort":  get_val("notify_smtp_port")
                           if get_val("notify_smtp_port") is not None else 587,
        "notifySmtpUser":  get_val("notify_smtp_user") or "",
        "notifySmtpTls":   bool(get_val("notify_smtp_tls", True)),
        "notifyFromAddr":  get_val("notify_from_addr") or "",
        "notifyToAddrs":   get_val("notify_to_addrs") or "",

        # Password: never returned, only whether it's set
        "notifyHasPass":   has_pass,

        "updatedAt": get_val("updated_at").isoformat() if get_val("updated_at") else None,
    }


@bp.route("/api/v1/settings", methods=["GET"])
@login_required
def api_settings_get():
    try:
        with get_conn() as conn, conn.cursor() as cur:
            s = _get_settings(cur)
    except Exception as e:
        return jsonify({"status": "error", "error": str(e)}), 500
    return jsonify({"status": "success", "data": s})


@bp.route("/api/v1/settings", methods=["PUT"])
@admin_required
def api_settings_update():
    body = request.get_json(silent=True) or {}
    updates, params = [], []

    # Nullable strings — allowed to become NULL when the user clears the field
    str_mapping = {
        "orgName":           "org_name",
        "orgType":           "org_type",
        "city":              "city",
        "state":             "state",
        "dpoName":           "dpo_name",
        "dpoEmail":          "dpo_email",
        "dpoPhone":          "dpo_phone",
        "dpdpId":            "dpdp_id",
        "autoreport":        "autoreport",
        "notifyWebhookUrl":  "notify_webhook_url",
        "notifySmtpHost":    "notify_smtp_host",
        "notifySmtpUser":    "notify_smtp_user",
        "notifyFromAddr":    "notify_from_addr",
        "notifyToAddrs":     "notify_to_addrs",
    }
    bool_mapping = {
        "notifySmtpTls": "notify_smtp_tls",
    }
    int_mapping = {
        "notifySmtpPort":         "notify_smtp_port",
        "notifyEscalateAfterMin": "notify_escalate_after_min",
    }

    # Channel: validated separately because it drives the notifier's dispatch
    if "notifyChannel" in body:
        channel = (body["notifyChannel"] or "none").strip().lower()
        if channel not in ("none", "slack", "teams", "smtp", "gmail"):
            return jsonify({
                "status": "error",
                "error": "notifyChannel must be one of: none, slack, teams, smtp, gmail",
            }), 400
        # "gmail" is stored as smtp so the notifier only needs one sender
        if channel == "gmail":
            channel = "smtp"
        updates.append("notify_channel = %s")
        params.append(channel)

    # Min-severity: validated against the notifier's rank
    if "notifyMinSeverity" in body:
        sev = (body["notifyMinSeverity"] or "high").strip().lower()
        if sev not in ("medium", "high", "critical"):
            return jsonify({
                "status": "error",
                "error": "notifyMinSeverity must be medium, high, or critical",
            }), 400
        updates.append("notify_min_severity = %s")
        params.append(sev)

    for js_key, db_col in str_mapping.items():
        if js_key in body:
            updates.append(f"{db_col} = %s")
            params.append((body[js_key] or "").strip() or None)

    for js_key, db_col in bool_mapping.items():
        if js_key in body:
            v = body[js_key]
            if isinstance(v, str):
                v = v.strip().lower() in ("1", "true", "yes", "on")
            else:
                v = bool(v)
            updates.append(f"{db_col} = %s")
            params.append(v)

    for js_key, db_col in int_mapping.items():
        if js_key in body:
            try:
                n = int(body[js_key])
            except (TypeError, ValueError):
                return jsonify({"status": "error",
                                "error": f"{js_key} must be an integer"}), 400
            updates.append(f"{db_col} = %s")
            params.append(n)

    # SMTP password: only overwrite when a non-empty, non-masked value is sent
    if "notifySmtpPass" in body:
        new_pass = body["notifySmtpPass"]
        if isinstance(new_pass, str):
            new_pass = new_pass.strip()
            if new_pass and new_pass != "***":
                updates.append("notify_smtp_pass = %s")
                params.append(new_pass)

    if not updates:
        return jsonify({"status": "error", "error": "no settings fields provided"}), 400

    updates.append("updated_at = now()")
    audit_keys = ", ".join(
        k for k in body
        if k in str_mapping or k in bool_mapping or k in int_mapping
        or k in ("notifyChannel", "notifyMinSeverity", "notifySmtpPass")
    )

    try:
        with get_conn() as conn, conn.cursor() as cur:
            cur.execute(f"UPDATE settings SET {', '.join(updates)} WHERE id = 1", params)
            audit(cur, "Settings updated", "Settings", audit_keys,
                  actor=session.get("display_name") or "Administrator")
            s = _get_settings(cur)
    except Exception as e:
        return jsonify({"status": "error", "error": str(e)}), 500

    return jsonify({"status": "success", "data": s})


# ── Test notification ────────────────────────────────────────────────────
@bp.route("/api/v1/settings/test-notification", methods=["POST"])
@admin_required
def api_settings_test_notification():
    """Send a test message via the currently-configured channel."""
    from ..notifier import _load_settings, _dispatch
    try:
        with get_conn() as conn, conn.cursor() as cur:
            cfg = _load_settings(cur)
        if (cfg.get("channel") or "none") == "none":
            return jsonify({"status": "error", "error": "no channel configured"}), 400

        _dispatch(cfg,
          "[ZeroRespond] Test notification",
          text="This is a test message from ZeroRespond.",
          html=None,
          markdown=":white_check_mark: Test notification from ZeroRespond — channel is working.")
        return jsonify({"status": "success", "data": {"channel": cfg["channel"]}})
    except Exception as e:
        return jsonify({"status": "error", "error": str(e)}), 502


# ── Users ────────────────────────────────────────────────────────────────
@bp.route("/api/v1/users", methods=["GET"])
@login_required
def api_users_list():
    try:
        with get_conn() as conn, conn.cursor() as cur:
            cur.execute("""
                SELECT id, username, display_name, email, role, status, last_login, created_at
                FROM users ORDER BY id
            """)
            rows = cur.fetchall()
    except Exception as e:
        return jsonify({"status": "error", "error": str(e)}), 500

    data = [{
        "id":          r["id"],
        "username":    r["username"],
        "displayName": r["display_name"],
        "email":       r["email"],
        "role":        r["role"],
        "status":      r["status"],
        "lastLogin":   r["last_login"].isoformat() if r["last_login"] else None,
        "createdAt":   r["created_at"].isoformat(),
    } for r in rows]

    return jsonify({"status": "success", "count": len(data), "data": data})


@bp.route("/api/v1/users", methods=["POST"])
@admin_required
def api_users_create():
    body = request.get_json(silent=True) or {}
    username = (body.get("username") or "").strip().lower()
    display  = (body.get("displayName") or "").strip()
    email    = (body.get("email") or "").strip() or None
    password = body.get("password") or ""
    role     = (body.get("role") or "user").lower()

    if not username or not display or not password:
        return jsonify({"status": "error",
                        "error": "username, displayName, and password are required"}), 400
    if role not in ("admin", "user"):
        return jsonify({"status": "error", "error": "role must be admin or user"}), 400
    if len(password) < 8:
        return jsonify({"status": "error",
                        "error": "password must be at least 8 characters"}), 400

    try:
        with get_conn() as conn, conn.cursor() as cur:
            cur.execute(
                "INSERT INTO users (username, display_name, email, password_hash, role) "
                "VALUES (%s, %s, %s, %s, %s) RETURNING *",
                (username, display, email, hash_password(password), role),
            )
            new = cur.fetchone()
            audit(cur, "User created", new["username"],
                  f"Role: {new['role']}", actor=session["display_name"])
    except psycopg2.errors.UniqueViolation:
        return jsonify({"status": "error",
                        "error": f"username '{username}' already exists"}), 409
    except Exception as e:
        return jsonify({"status": "error", "error": str(e)}), 500

    return jsonify({"status": "success", "data": {
        "id":          new["id"],
        "username":    new["username"],
        "displayName": new["display_name"],
        "email":       new["email"],
        "role":        new["role"],
        "status":      new["status"],
        "lastLogin":   None,
        "createdAt":   new["created_at"].isoformat(),
    }}), 201


@bp.route("/api/v1/users/<int:user_id>", methods=["PATCH"])
@admin_required
def api_users_update(user_id):
    body = request.get_json(silent=True) or {}
    updates, params = [], []

    if "status" in body:
        status = (body["status"] or "").lower()
        if status not in ("active", "disabled"):
            return jsonify({"status": "error",
                            "error": "status must be active or disabled"}), 400
        updates.append("status = %s"); params.append(status)

    if "role" in body:
        role = (body["role"] or "").lower()
        if role not in ("admin", "user"):
            return jsonify({"status": "error",
                            "error": "role must be admin or user"}), 400
        updates.append("role = %s"); params.append(role)

    if not updates:
        return jsonify({"status": "error", "error": "no fields to update"}), 400

    params.append(user_id)
    try:
        with get_conn() as conn, conn.cursor() as cur:
            cur.execute(f"UPDATE users SET {', '.join(updates)} WHERE id = %s RETURNING *", params)
            row = cur.fetchone()
            if not row:
                return jsonify({"status": "error", "error": "user not found"}), 404
            audit(cur, "User updated", row["username"],
                  ", ".join(f"{k}={v}" for k, v in body.items()),
                  actor=session["display_name"])
    except Exception as e:
        return jsonify({"status": "error", "error": str(e)}), 500

    return jsonify({"status": "success"})