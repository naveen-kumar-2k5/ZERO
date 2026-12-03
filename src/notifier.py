"""
ZeroRespond — notifications via Slack, Microsoft Teams, or Gmail/SMTP.

HTML email template is inline-CSS + table-based (the only thing that renders
reliably in Gmail and Outlook). Slack and Teams get Markdown, which they
render natively.

Failure to send is recorded in case_notifications (ok=false, error=…)
and NEVER breaks case creation.
"""
import html
import smtplib
import ssl
from email.message import EmailMessage

import requests

from .db import get_conn
from .helpers import audit


SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
SEVERITY_COLOR = {
    "critical": "#991b1b",
    "high":     "#c2410c",
    "medium":   "#a16207",
    "low":      "#15803d",
}
SEVERITY_LABEL = {
    "critical": "CRITICAL",
    "high":     "HIGH",
    "medium":   "MEDIUM",
    "low":      "LOW",
}


def _load_settings(cur) -> dict:
    cur.execute("""
        SELECT notify_channel, notify_webhook_url,
               notify_min_severity, notify_escalate_after_min,
               notify_smtp_host, notify_smtp_port, notify_smtp_user,
               notify_smtp_pass, notify_smtp_tls, notify_from_addr,
               notify_to_addrs
        FROM settings WHERE id = 1
    """)
    r = cur.fetchone()
    if not r:
        return {"channel": "none"}
    return {
        "channel":        (r["notify_channel"] or "none").lower(),
        "webhook_url":    r["notify_webhook_url"] or "",
        "min_severity":   (r["notify_min_severity"] or "high").lower(),
        "escalate_min":   int(r["notify_escalate_after_min"] or 30),
        "smtp_host":      r["notify_smtp_host"] or "",
        "smtp_port":      int(r["notify_smtp_port"] or 587),
        "smtp_user":      r["notify_smtp_user"] or "",
        "smtp_pass":      r["notify_smtp_pass"] or "",
        "smtp_tls":       bool(r["notify_smtp_tls"]),
        "from_addr":      r["notify_from_addr"] or "",
        "to_addrs":       [a.strip() for a in (r["notify_to_addrs"] or "").split(",") if a.strip()],
    }


def _severity_at_least(actual: str, minimum: str) -> bool:
    return SEVERITY_RANK.get((actual or "").lower(), 0) >= SEVERITY_RANK.get(minimum.lower(), 99)


# ── HTML email template (inline CSS, table-based) ────────────────────────
def _case_email_html(case: dict, case_url: str) -> str:
    sev    = (case["severity"] or "medium").lower()
    color  = SEVERITY_COLOR.get(sev, "#c81e2b")
    label  = SEVERITY_LABEL.get(sev, sev.upper())
    ref    = html.escape(case["case_ref"] or "—")
    threat = html.escape(case["threat_type"] or "—")
    agent  = html.escape(case["agent_name"] or "—")
    source = html.escape(case["source_ip"] or "—")
    target = html.escape(case["target_user"] or "—")
    when   = case["opened_at"].astimezone().strftime("%d %b %Y, %H:%M %Z")

    def _row(label: str, value: str) -> str:
        return f"""
        <tr>
          <td style="padding:8px 12px;border-bottom:1px solid #e5e7eb;
                     font-size:12px;color:#6b7280;width:130px;
                     font-family:Arial,sans-serif;">{label}</td>
          <td style="padding:8px 12px;border-bottom:1px solid #e5e7eb;
                     font-size:13px;color:#111827;font-weight:600;
                     font-family:Arial,sans-serif;">{value}</td>
        </tr>"""

    return f"""<!DOCTYPE html>
<html>
<head><meta charset="utf-8"></head>
<body style="margin:0;padding:0;background:#f3f4f6;font-family:Arial,sans-serif;">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0"
       style="background:#f3f4f6;padding:24px 0;">
  <tr><td align="center">
    <table role="presentation" width="600" cellpadding="0" cellspacing="0"
           style="background:#ffffff;border-radius:8px;overflow:hidden;
                  box-shadow:0 1px 3px rgba(0,0,0,0.1);">
      <!-- Header -->
      <tr><td style="background:#111827;padding:20px 24px;">
        <div style="font-size:18px;font-weight:800;color:#ffffff;
                    letter-spacing:-0.3px;font-family:Arial,sans-serif;">
          Zero<span style="color:#f87171;">Respond</span>
        </div>
        <div style="font-size:12px;color:#9ca3af;margin-top:2px;">
          Incident Response Platform
        </div>
      </td></tr>

      <!-- Severity banner -->
      <tr><td style="background:{color};padding:12px 24px;">
        <div style="font-size:13px;font-weight:800;color:#ffffff;
                    letter-spacing:0.5px;font-family:Arial,sans-serif;">
          {label} · New incident case
        </div>
      </td></tr>

      <!-- Title -->
      <tr><td style="padding:20px 24px 8px;">
        <div style="font-size:16px;font-weight:700;color:#111827;
                    font-family:Arial,sans-serif;">
          {ref} — {threat}
        </div>
        <div style="font-size:13px;color:#6b7280;margin-top:4px;">
          Detection opened on <strong style="color:#111827;">{agent}</strong>
        </div>
      </td></tr>

      <!-- Details table -->
      <tr><td style="padding:8px 24px 0;">
        <table role="presentation" width="100%" cellpadding="0" cellspacing="0"
               style="border:1px solid #e5e7eb;border-radius:6px;
                      overflow:hidden;">
          {_row("Case reference", ref)}
          {_row("Severity", f'<span style="color:{color};">{label}</span>')}
          {_row("Attack type", threat)}
          {_row("Affected system", agent)}
          {_row("Source IP", source)}
          {_row("Target user", target)}
          {_row("Opened at", when)}
        </table>
      </td></tr>

      <!-- CTA -->
      <tr><td style="padding:20px 24px 8px;" align="center">
        <a href="{html.escape(case_url)}"
           style="display:inline-block;padding:11px 24px;
                  background:#c81e2b;color:#ffffff;text-decoration:none;
                  font-size:13px;font-weight:700;border-radius:6px;
                  font-family:Arial,sans-serif;">
          Open in ZeroRespond →
        </a>
      </td></tr>

      <!-- Footer -->
      <tr><td style="padding:16px 24px 24px;border-top:1px solid #e5e7eb;
                     background:#f9fafb;">
        <div style="font-size:11px;color:#6b7280;line-height:1.5;
                    font-family:Arial,sans-serif;">
          You are receiving this because ZeroRespond is configured to alert
          on new high-severity incident cases.<br>
          Manage notification settings in
          <a href="{html.escape(case_url.rsplit('/', 2)[0])}/settings"
             style="color:#c81e2b;text-decoration:none;">Settings</a>.
          &nbsp;·&nbsp; ZeroRespond v1.0 — Team Zero, KCT.
        </div>
      </td></tr>
    </table>
  </td></tr>
</table>
</body>
</html>"""


def _case_email_text(case: dict, case_url: str) -> str:
    """Plaintext fallback — used by clients that don't render HTML."""
    when = case["opened_at"].astimezone().strftime("%d %b %Y, %H:%M %Z")
    return (
        f"ZeroRespond — {SEVERITY_LABEL.get((case['severity'] or 'medium').lower(), 'ALERT')} case\n"
        f"═══════════════════════════════════════════════════\n"
        f"Case:            {case['case_ref']}\n"
        f"Severity:        {(case['severity'] or 'medium').upper()}\n"
        f"Attack type:     {case['threat_type'] or '—'}\n"
        f"Affected system: {case['agent_name'] or '—'}\n"
        f"Source IP:       {case['source_ip'] or '—'}\n"
        f"Target user:     {case['target_user'] or '—'}\n"
        f"Opened at:       {when}\n"
        f"\n"
        f"Open in ZeroRespond:\n{case_url}\n"
        f"\n"
        f"You are receiving this because ZeroRespond is configured to alert\n"
        f"on new high-severity incident cases.\n"
        f"\n"
        f"— ZeroRespond v1.0 · Team Zero, KCT\n"
    )


def _escalation_email_html(case: dict, case_url: str, minutes: int) -> str:
    sev   = (case["severity"] or "medium").lower()
    color = SEVERITY_COLOR.get(sev, "#c81e2b")
    label = SEVERITY_LABEL.get(sev, sev.upper())
    ref   = html.escape(case["case_ref"] or "—")
    threat = html.escape(case["threat_type"] or "—")
    agent  = html.escape(case["agent_name"] or "—")
    when   = case["opened_at"].astimezone().strftime("%d %b %Y, %H:%M %Z")

    return f"""<!DOCTYPE html>
<html>
<head><meta charset="utf-8"></head>
<body style="margin:0;padding:0;background:#f3f4f6;font-family:Arial,sans-serif;">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0"
       style="background:#f3f4f6;padding:24px 0;">
  <tr><td align="center">
    <table role="presentation" width="600" cellpadding="0" cellspacing="0"
           style="background:#ffffff;border-radius:8px;overflow:hidden;
                  box-shadow:0 1px 3px rgba(0,0,0,0.1);">
      <tr><td style="background:#111827;padding:20px 24px;">
        <div style="font-size:18px;font-weight:800;color:#ffffff;">
          Zero<span style="color:#f87171;">Respond</span>
        </div>
        <div style="font-size:12px;color:#9ca3af;margin-top:2px;">
          Incident Response Platform
        </div>
      </td></tr>

      <tr><td style="background:#7f1d1d;padding:12px 24px;">
        <div style="font-size:13px;font-weight:800;color:#ffffff;
                    letter-spacing:0.5px;">
          ⚠ ESCALATION · Case unacknowledged for {minutes}+ min
        </div>
      </td></tr>

      <tr><td style="padding:20px 24px 8px;">
        <div style="font-size:16px;font-weight:700;color:#111827;">
          {ref} — {threat}
        </div>
        <div style="font-size:13px;color:#6b7280;margin-top:4px;">
          Opened on <strong style="color:#111827;">{agent}</strong> at {when}
        </div>
        <div style="font-size:13px;color:#991b1b;margin-top:12px;
                    padding:12px;background:#fef2f2;border-left:3px solid #991b1b;
                    border-radius:4px;">
          This case has not been acknowledged. If it involves personal data,
          the CERT-In 6-hour reporting window is running.
        </div>
      </td></tr>

      <tr><td style="padding:20px 24px;" align="center">
        <a href="{html.escape(case_url)}"
           style="display:inline-block;padding:11px 24px;
                  background:#7f1d1d;color:#ffffff;text-decoration:none;
                  font-size:13px;font-weight:700;border-radius:6px;">
          Acknowledge now →
        </a>
      </td></tr>

      <tr><td style="padding:16px 24px 24px;border-top:1px solid #e5e7eb;
                     background:#f9fafb;">
        <div style="font-size:11px;color:#6b7280;">
          Severity: <strong style="color:{color};">{label}</strong>
          &nbsp;·&nbsp; Escalation threshold: {minutes} minutes.
        </div>
      </td></tr>
    </table>
  </td></tr>
</table>
</body>
</html>"""


def _escalation_email_text(case: dict, case_url: str, minutes: int) -> str:
    when = case["opened_at"].astimezone().strftime("%d %b %Y, %H:%M %Z")
    return (
        f"ZeroRespond — ESCALATION\n"
        f"═══════════════════════════════════════════════════\n"
        f"Case:            {case['case_ref']}\n"
        f"Severity:        {(case['severity'] or 'medium').upper()}\n"
        f"Attack type:     {case['threat_type'] or '—'}\n"
        f"Affected system: {case['agent_name'] or '—'}\n"
        f"Opened at:       {when}\n"
        f"\n"
        f"This case has not been acknowledged for {minutes}+ minutes.\n"
        f"If it involves personal data, the CERT-In 6-hour reporting\n"
        f"window is running.\n"
        f"\n"
        f"Open in ZeroRespond:\n{case_url}\n"
    )


# ── Channel senders ──────────────────────────────────────────────────────
def _send_slack(cfg: dict, subject: str, body_md: str) -> None:
    url = cfg.get("webhook_url") or ""
    if not url:
        raise RuntimeError("Slack webhook URL is not configured")
    r = requests.post(url, json={"text": f"*{subject}*\n{body_md}"}, timeout=10)
    if r.status_code >= 400:
        raise RuntimeError(f"Slack HTTP {r.status_code}: {r.text[:200]}")


def _send_teams(cfg: dict, subject: str, body_md: str) -> None:
    url = cfg.get("webhook_url") or ""
    if not url:
        raise RuntimeError("Teams webhook URL is not configured")
    payload = {
        "@type":      "MessageCard",
        "@context":   "https://schema.org/extensions",
        "summary":    subject,
        "themeColor": "c81e2b",
        "title":      subject,
        "text":       body_md,
    }
    r = requests.post(url, json=payload, timeout=10)
    if r.status_code >= 400:
        raise RuntimeError(f"Teams HTTP {r.status_code}: {r.text[:200]}")


def _send_smtp(cfg: dict, subject: str, body_text: str, body_html: str | None = None) -> None:
    host = cfg.get("smtp_host") or ""
    to   = cfg.get("to_addrs") or []
    if not host:
        raise RuntimeError("SMTP host is not configured")
    if not to:
        raise RuntimeError("SMTP recipient list is empty")

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"]    = cfg.get("from_addr") or cfg.get("smtp_user")
    msg["To"]      = ", ".join(to)
    msg.set_content(body_text)
    if body_html:
        msg.add_alternative(body_html, subtype="html")

    if cfg.get("smtp_tls"):
        ctx = ssl.create_default_context()
        with smtplib.SMTP(host, cfg["smtp_port"], timeout=15) as s:
            s.starttls(context=ctx)
            if cfg.get("smtp_user"):
                s.login(cfg["smtp_user"], cfg["smtp_pass"])
            s.send_message(msg)
    else:
        with smtplib.SMTP(host, cfg["smtp_port"], timeout=15) as s:
            if cfg.get("smtp_user"):
                s.login(cfg["smtp_user"], cfg["smtp_pass"])
            s.send_message(msg)


def _dispatch(cfg: dict, subject: str, *, text: str, html: str | None = None,
              markdown: str | None = None) -> None:
    channel = (cfg.get("channel") or "none").lower()
    if channel == "none":
        raise RuntimeError("no notification channel is configured")
    if channel in ("slack", "teams"):
        body = markdown or text
        sender = _send_slack if channel == "slack" else _send_teams
        sender(cfg, subject, body)
    elif channel in ("smtp", "gmail"):
        _send_smtp(cfg, subject, text, html)
    else:
        raise RuntimeError(f"unknown channel: {channel!r}")


def _record(cur, case_id: int, kind: str, cfg: dict,
            subject: str, ok: bool, error: str | None) -> None:
    if cfg.get("channel") in ("slack", "teams"):
        to_display = (cfg.get("webhook_url") or "")[:80]
    else:
        to_display = ", ".join(cfg.get("to_addrs") or [])
    cur.execute("""
        INSERT INTO case_notifications
            (case_id, channel, kind, to_addrs, subject, ok, error)
        VALUES (%s, %s, %s, %s, %s, %s, %s)
    """, (case_id, cfg.get("channel", "none"), kind, to_display, subject, ok, error))


# ── Public API ───────────────────────────────────────────────────────────
def notify_new_case(case_id: int, base_url: str = "") -> None:
    """base_url: e.g. 'http://192.168.244.131:5001' — used to build the CTA link."""
    try:
        with get_conn() as conn, conn.cursor() as cur:
            cur.execute("""
                SELECT id, case_ref, severity, threat_type, agent_name,
                       source_ip, target_user, opened_at, status
                FROM cases WHERE id = %s
            """, (case_id,))
            case = cur.fetchone()
            if not case:
                return

            cfg = _load_settings(cur)
            if cfg.get("channel") == "none":
                return
            if not _severity_at_least(case["severity"], cfg["min_severity"]):
                return

            case_url = f"{base_url.rstrip('/')}/incidents/{case_id}" if base_url else f"/incidents/{case_id}"

            subject = f"[ZeroRespond] {SEVERITY_LABEL.get((case['severity'] or 'medium').lower(), 'ALERT')} — {case['case_ref']} · {case['threat_type']} on {case['agent_name']}"

            text     = _case_email_text(case, case_url)
            htmlbody = _case_email_html(case, case_url)
            md       = (
                f"*Severity:* {case['severity'].upper()}\n"
                f"*Attack:*   {case['threat_type']}\n"
                f"*Agent:*    {case['agent_name']}\n"
                f"*Source:*   {case['source_ip'] or '—'}\n"
                f"*Target:*   {case['target_user'] or '—'}\n"
                f"*Opened:*   {case['opened_at'].astimezone().strftime('%d %b %Y, %H:%M %Z')}\n"
                f"<{case_url}|Open in ZeroRespond →>"
            )

            try:
                _dispatch(cfg, subject, text=text, html=htmlbody, markdown=md)
                _record(cur, case_id, "new_case", cfg, subject, True, None)
                audit(cur, "Notification sent", case["case_ref"],
                      f"channel={cfg['channel']}", actor="System")
            except Exception as e:
                _record(cur, case_id, "new_case", cfg, subject, False, str(e)[:400])
                audit(cur, "Notification failed", case["case_ref"],
                      f"{cfg['channel']}: {str(e)[:200]}", actor="System")
    except Exception:
        pass


def escalate_unacked_cases(base_url: str = "") -> None:
    try:
        with get_conn() as conn, conn.cursor() as cur:
            cfg = _load_settings(cur)
            if cfg.get("channel") == "none":
                return

            cur.execute("""
                SELECT c.id, c.case_ref, c.severity, c.threat_type,
                       c.agent_name, c.opened_at
                FROM cases c
                WHERE c.status IN ('open', 'investigating')
                  AND c.opened_at < now() - (%s || ' minutes')::interval
                  AND NOT EXISTS (
                      SELECT 1 FROM case_notifications n
                      WHERE n.case_id = c.id AND n.kind = 'escalation' AND n.ok = TRUE
                  )
            """, (cfg["escalate_min"],))
            rows = cur.fetchall()

            for c in rows:
                case_url = f"{base_url.rstrip('/')}/incidents/{c['id']}" if base_url else f"/incidents/{c['id']}"
                subject  = f"[ZeroRespond ESCALATION] {c['case_ref']} unacknowledged {cfg['escalate_min']}+ min"

                text = _escalation_email_text(c, case_url, cfg["escalate_min"])
                htmlbody = _escalation_email_html(c, case_url, cfg["escalate_min"])
                md = (
                    f":rotating_light: *ESCALATION* — unacknowledged {cfg['escalate_min']}+ min\n"
                    f"*Case:*     {c['case_ref']}\n"
                    f"*Severity:* {c['severity'].upper()}\n"
                    f"*Agent:*    {c['agent_name']}\n"
                    f"<{case_url}|Acknowledge now →>"
                )

                try:
                    _dispatch(cfg, subject, text=text, html=htmlbody, markdown=md)
                    _record(cur, c["id"], "escalation", cfg, subject, True, None)
                    audit(cur, "Escalation sent", c["case_ref"],
                          f"channel={cfg['channel']}", actor="System")
                except Exception as e:
                    _record(cur, c["id"], "escalation", cfg, subject, False, str(e)[:400])
    except Exception:
        pass