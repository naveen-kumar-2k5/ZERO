"""Per-case reporting deadlines (DPDP 6h CERT-In, 72h DPDP Board)."""
from datetime import datetime, timezone, timedelta

from flask import Blueprint, jsonify

from ..db import get_conn
from ..helpers import login_required


bp = Blueprint("deadline", __name__)

CERT_IN_HOURS = 6
DPDP_HOURS    = 72


def _hours_left(deadline: datetime) -> float:
    return (deadline - datetime.now(timezone.utc)).total_seconds() / 3600.0


@bp.route("/api/v1/incidents/<int:case_id>/deadline")
@login_required
def api_case_deadline(case_id):
    try:
        with get_conn() as conn, conn.cursor() as cur:
            cur.execute("""
                SELECT opened_at, closed_at, status, case_ref
                FROM cases WHERE id = %s
            """, (case_id,))
            row = cur.fetchone()
            if not row:
                return jsonify({"status": "error", "error": "case not found"}), 404
    except Exception as e:
        return jsonify({"status": "error", "error": str(e)}), 500

    opened = row["opened_at"]
    closed = row["closed_at"]
    ref_now = closed or datetime.now(timezone.utc)

    cert_deadline = opened + timedelta(hours=CERT_IN_HOURS)
    dpdp_deadline = opened + timedelta(hours=DPDP_HOURS)

    cert_hours = _hours_left(cert_deadline) if not closed else 0.0
    dpdp_hours = _hours_left(dpdp_deadline) if not closed else 0.0

    def _status(hours_left: float) -> str:
        if hours_left <= 0:      return "expired"
        if hours_left <= 0.2 * (CERT_IN_HOURS if hours_left < 24 else DPDP_HOURS):
            return "urgent"
        if hours_left <= 4:      return "warn"
        return "ok"

    return jsonify({"status": "success", "data": {
        "caseRef": row["case_ref"],
        "openedAt":    opened.isoformat(),
        "closedAt":    closed.isoformat() if closed else None,
        "certIn": {
            "hours":    CERT_IN_HOURS,
            "deadline": cert_deadline.isoformat(),
            "hoursLeft": round(cert_hours, 2),
            "state":    "met" if closed else _status(cert_hours),
        },
        "dpdpBoard": {
            "hours":    DPDP_HOURS,
            "deadline": dpdp_deadline.isoformat(),
            "hoursLeft": round(dpdp_hours, 2),
            "state":    "met" if closed else _status(dpdp_hours),
        },
        "closed": bool(closed),
    }})