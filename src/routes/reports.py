"""Incident report generation and persistence."""
from datetime import datetime, timezone, timedelta
import base64
import psycopg2.extras
from flask import Blueprint, jsonify, request,session

from ..db import get_conn
from ..helpers import login_required, audit, case_event, row_to_case
from ..playbooks import PLAYBOOKS


bp = Blueprint("reports", __name__)


def _get_settings(cur):
    cur.execute("SELECT * FROM settings WHERE id = 1")
    row = cur.fetchone()
    if not row:
        cur.execute("INSERT INTO settings (id) VALUES (1) RETURNING *")
        row = cur.fetchone()
    return {
        "orgName":   row["org_name"],
        "orgType":   row["org_type"],
        "city":      row["city"],
        "state":     row["state"],
        "dpoName":   row["dpo_name"],
        "dpoEmail":  row["dpo_email"],
        "dpoPhone":  row["dpo_phone"],
        "dpdpId":    row["dpdp_id"] or "",
        "autoreport": row["autoreport"],
        "updatedAt": row["updated_at"].isoformat() if row["updated_at"] else None,
    }


def _compose_cert_email(case, events, settings):
    when     = case.get("openedAtIst") or "—"
    caseRef  = case.get("caseRef")     or "—"
    agent    = case.get("agent")       or "—"
    threat   = case.get("threatType")  or "—"
    persons  = case.get("personsAffected") or 0
    cats     = case.get("dataCategories") or "Not yet classified"
    severity = (case.get("severity") or "medium").capitalize()
    source   = case.get("sourceIp")   or "unknown external address"
    target   = case.get("targetUser") or "—"

    org_name  = settings.get("orgName")  or "Kumaraguru College of Technology"
    org_city  = settings.get("city")     or "Coimbatore"
    org_state = settings.get("state")    or "Tamil Nadu"
    dpo_name  = settings.get("dpoName")  or "Data Protection Officer"
    dpo_email = settings.get("dpoEmail") or ""

    # Only count successful step_run executions. Failed attempts belong in the
    # incident report (for transparency) but NOT in the CERT-In "actions taken"
    # list, which is a statement of what we actually did.
    successful_runs = []
    for e in events:
        if e["kind"] != "step_run":
            continue
        msg = e.get("message") or ""
        # _case_event writes: "Step N executed on <agent> (ok|failed)"
        if msg.endswith("(ok)"):
            successful_runs.append((e["createdAtIst"], msg))

    # Pair successful executions with the manual step completions.
    manual_completions = [
        (e["createdAtIst"], e["message"])
        for e in events if e["kind"] == "step_done"
    ]

    actions = sorted(successful_runs + manual_completions, key=lambda x: x[0])

    lines = [
        "To: incident@cert-in.org.in",
        f"Subject: Data Breach Notification — {org_name} — {caseRef}",
        "",
        "Dear CERT-In Team,",
        "",
        "We are reporting a data breach as required under the Digital Personal",
        "Data Protection Act 2023, Section 8(6).",
        "",
        f"Organisation: {org_name}, {org_city}, {org_state}",
        f"Case Reference: {caseRef}",
        f"Severity: {severity}",
        f"Incident Type: {threat}",
        f"Affected System: {agent}",
        f"Source of Attack: {source}",
        f"Targeted Account: {target}",
        f"Data Categories Affected: {cats}",
        f"Approximate Persons Affected: {persons}",
        f"Date & Time of Discovery: {when}",
        "",
        "Response Actions Taken:",
    ]
    if actions:
        for i, (_ts, msg) in enumerate(actions, 1):
            lines.append(f"  {i}. {msg}")
    else:
        lines.append("  (see attached incident report)")

    lines.append("")
    lines.append("Immediate containment steps have been taken and the affected system")
    lines.append("has been secured. A full incident report is attached to this notification.")
    lines.append("")
    lines.append("Yours sincerely,")
    lines.append(dpo_name)
    if dpo_email:
        lines.append(dpo_email)
    lines.append(f"{org_name}, {org_city}")

    return "\n".join(lines)

def _build_report_payload(case_id, cur):
    cur.execute("SELECT * FROM cases WHERE id = %s", (case_id,))
    row = cur.fetchone()
    if not row:
        return None, "case not found"

    pb = PLAYBOOKS.get(row["playbook_key"] or "")
    if not pb:
        return None, "no playbook for case"
    if row["cur_step"] < row["total_steps"]:
        return None, f"playbook incomplete ({row['cur_step']}/{row['total_steps']} steps done)"

    cur.execute(
        "SELECT kind, message, actor, created_at "
        "FROM case_events WHERE case_id = %s ORDER BY created_at",
        (case_id,),
    )
    events = [{
        "kind":         r["kind"],
        "message":      r["message"],
        "actor":        r["actor"],
        "createdAt":    r["created_at"].isoformat(),
        "createdAtIst": r["created_at"].astimezone(
            timezone(timedelta(hours=5, minutes=30))
        ).strftime("%d %b %Y, %H:%M IST"),
    } for r in cur.fetchall()]

    cur.execute(
        "SELECT id, filename, kind, notes, uploaded_by, created_at, "
        "       content_type, file_size, file_blob "
        "FROM case_evidence WHERE case_id = %s ORDER BY created_at",
        (case_id,),
    )
    evidence = []
    for r in cur.fetchall():
        entry = {
            "id":          r["id"],
            "filename":    r["filename"],
            "kind":        r["kind"],
            "notes":       r["notes"],
            "uploadedBy":  r["uploaded_by"],
            "createdAt":   r["created_at"].isoformat(),
            "contentType": r["content_type"],
            "fileSize":    r["file_size"],
            "hasFile":     bool(r["file_blob"]),
        }
        # Embed image bytes as base64 only for small images, so the
        # snapshot doesn't explode for PCAPs and multi-megabyte logs.
        # 2 MB is the cutoff: bigger than that bloats the PDF and the
        # reports.snapshot column.
        ct = (r["content_type"] or "").lower()
        if (ct.startswith("image/") and r["file_blob"] and
                r["file_size"] and r["file_size"] <= 2 * 1024 * 1024):
            entry["thumbnailB64"] = base64.b64encode(bytes(r["file_blob"])).decode("ascii")
        evidence.append(entry)

    case     = row_to_case(row)
    pbdef    = {"key": row["playbook_key"], "name": pb["name"], "steps": pb["steps"]}
    settings = _get_settings(cur)
    cert_email = _compose_cert_email(case, events, settings)

    return {
        "case":         case,
        "playbook":     pbdef,
        "events":       events,
        "evidence":     evidence,
        "organisation": {
            "name":     settings["orgName"],
            "type":     settings["orgType"],
            "city":     settings["city"],
            "state":    settings["state"],
            "dpoName":  settings["dpoName"],
            "dpoEmail": settings["dpoEmail"],
        },
        "certEmail":    cert_email,
        "generatedAt":  datetime.now(timezone.utc).isoformat(),
    }, None

@bp.route("/api/v1/reports", methods=["GET"])
@login_required
def api_reports_list():
    try:
        with get_conn() as conn, conn.cursor() as cur:
            cur.execute("""
                SELECT r.id, r.report_ref, r.case_id, r.created_at, r.generated_by,
                    c.case_ref, c.threat_type, c.severity
                FROM reports r
                JOIN cases c ON c.id = r.case_id
                ORDER BY r.created_at DESC
                LIMIT 50
            """)
            rows = cur.fetchall()
    except Exception as e:
        return jsonify({"status": "error", "error": str(e)}), 500

    data = [{
        "id":         r["id"],
        "reportRef":  r["report_ref"],
        "caseId":     r["case_id"],
        "caseRef":    r["case_ref"],
        "threatType": r["threat_type"],
        "severity":   r["severity"],
        "generatedBy":r["generated_by"],
        "generatedAt": r["created_at"].isoformat(),
        "generatedAtIst": r["created_at"].astimezone(
            timezone(timedelta(hours=5, minutes=30))
        ).strftime("%d %b %Y, %H:%M IST"),
    } for r in rows]

    return jsonify({"status": "success", "count": len(data), "data": data})


@bp.route("/api/v1/reports/preview/<int:case_id>", methods=["GET"])
@login_required
def api_report_preview(case_id):
    try:
        with get_conn() as conn, conn.cursor() as cur:
            payload, err = _build_report_payload(case_id, cur)
    except Exception as e:
        return jsonify({"status": "error", "error": str(e)}), 500
    if err:
        return jsonify({"status": "error", "error": err}), 400
    return jsonify({"status": "success", "data": payload})


@bp.route("/api/v1/reports", methods=["POST"])
@login_required
def api_report_generate():
    body = request.get_json(silent=True) or {}
    try:
        case_id = int(body.get("caseId"))
    except (TypeError, ValueError):
        return jsonify({"status": "error", "error": "caseId (int) is required"}), 400
    actor = (body.get("generatedBy") or "IT Team").strip()

    try:
        with get_conn() as conn, conn.cursor() as cur:
            payload, err = _build_report_payload(case_id, cur)
            if err:
                return jsonify({"status": "error", "error": err}), 400

            case_ref = payload["case"]["caseRef"]
            year     = datetime.now().year

            cur.execute("SELECT count(*) AS n FROM reports WHERE case_id = %s", (case_id,))
            seq = int(cur.fetchone()["n"]) + 1
            report_ref = f"ZR-{case_ref}-{year}-{seq:02d}"

            cur.execute(
                "INSERT INTO reports (report_ref, case_id, snapshot, generated_by) "
                "VALUES (%s, %s, %s, %s) RETURNING id, report_ref, created_at",
                (report_ref, case_id, psycopg2.extras.Json(payload), actor),
            )
            r = cur.fetchone()

            case_event(cur, case_id, "report",
                       f"Report generated — {r['report_ref']}", actor=actor)
            audit(cur, "Report generated", case_ref, r["report_ref"], actor=actor)
    except Exception as e:
        return jsonify({"status": "error", "error": str(e)}), 500

    return jsonify({"status": "success", "data": {
        "id":         r["id"],
        "reportRef":  r["report_ref"],
        "createdAt":  r["created_at"].isoformat(),
        "caseId":     case_id,
        "caseRef":    payload["case"]["caseRef"],
        "payload":    payload,
    }}), 201


@bp.route("/api/v1/reports/<int:report_id>", methods=["GET"])
@login_required
def api_report_get(report_id):
    try:
        with get_conn() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT id, report_ref, case_id, snapshot, generated_by, created_at "
                "FROM reports WHERE id = %s", (report_id,),
            )
            r = cur.fetchone()
    except Exception as e:
        return jsonify({"status": "error", "error": str(e)}), 500
    if not r:
        return jsonify({"status": "error", "error": "report not found"}), 404
    return jsonify({"status": "success", "data": {
        "id":         r["id"],
        "reportRef":  r["report_ref"],
        "caseId":     r["case_id"],
        "generatedBy":r["generated_by"],
        "createdAt":  r["created_at"].isoformat(),
        "payload":    r["snapshot"],
    }})
# ── PDF + named notices ─────────────────────────────────
@bp.route("/api/v1/reports/<int:report_id>/pdf", methods=["GET"])
@login_required
def api_report_pdf(report_id):
    """Render the stored report snapshot to a PDF and stream it."""
    from flask import Response
    from ..notices import build_pdf_report

    try:
        with get_conn() as conn, conn.cursor() as cur:
            cur.execute("SELECT report_ref, snapshot FROM reports WHERE id = %s",
                        (report_id,))
            r = cur.fetchone()
    except Exception as e:
        return jsonify({"status": "error", "error": str(e)}), 500
    if not r:
        return jsonify({"status": "error", "error": "report not found"}), 404

    try:
        pdf = build_pdf_report(r["snapshot"])
    except Exception as e:
        return jsonify({"status": "error", "error": f"pdf build failed: {e}"}), 500

    return Response(
        pdf,
        mimetype="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{r["report_ref"]}.pdf"',
            "Content-Length":      str(len(pdf)),
        },
    )


@bp.route("/api/v1/incidents/<int:case_id>/notices/<kind>", methods=["POST"])
@login_required
def api_case_notice_generate(case_id, kind):
    """Generate (and persist) a Board or Individual notice."""
    if kind not in ("board", "individual"):
        return jsonify({"status": "error",
                        "error": "kind must be 'board' or 'individual'"}), 400

    from ..notices import build_board_notice, build_individual_notice

    actor = session.get("display_name") or "IT Team"
    try:
        with get_conn() as conn, conn.cursor() as cur:
            payload, err = _build_report_payload(case_id, cur)
            if err:
                return jsonify({"status": "error", "error": err}), 400

            body = (build_board_notice(payload) if kind == "board"
                    else build_individual_notice(payload))

            cur.execute("""
                INSERT INTO case_notices (case_id, kind, body, generated_by)
                VALUES (%s, %s, %s, %s) RETURNING id, created_at
            """, (case_id, kind, body, actor))
            row = cur.fetchone()

            case_event(cur, case_id, "notice",
                       f"{kind.title()} notice generated", actor=actor)
            audit(cur, f"{kind.title()} notice generated", payload["case"]["caseRef"],
                  "stored in case_notices", actor=actor)
    except Exception as e:
        return jsonify({"status": "error", "error": str(e)}), 500

    return jsonify({"status": "success", "data": {
        "id":         row["id"],
        "kind":       kind,
        "body":       body,
        "createdAt":  row["created_at"].isoformat(),
    }}), 201


@bp.route("/api/v1/incidents/<int:case_id>/notices", methods=["GET"])
@login_required
def api_case_notices_list(case_id):
    try:
        with get_conn() as conn, conn.cursor() as cur:
            cur.execute("""
                SELECT id, kind, body, generated_by, created_at
                FROM case_notices WHERE case_id = %s ORDER BY created_at DESC
            """, (case_id,))
            rows = cur.fetchall()
    except Exception as e:
        return jsonify({"status": "error", "error": str(e)}), 500

    return jsonify({"status": "success", "data": [
        {"id": r["id"], "kind": r["kind"], "body": r["body"],
         "generatedBy": r["generated_by"],
         "createdAt": r["created_at"].isoformat()}
        for r in rows
    ]})