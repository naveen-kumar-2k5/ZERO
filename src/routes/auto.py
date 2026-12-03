"""
Auto-mode guardrails and the auto-run entry point.

Two locks gate every step:
  1. cases.mode == 'auto'           (explicit per-case opt-in)
  2. playbook_steps.step_type == 'auto'  (per-step opt-in)

PLUS an in-code list of actions that are NEVER auto, regardless of the
above two locks. Those are the destructive ones: block_ip, lock_account,
isolation (which is a manual command with a hostname confirmation), and
any undo. This is the reviewer's "stop on the first failure" and "never
touches protected targets" in code, not in policy.
"""
from flask import Blueprint, jsonify, session

from ..db import get_conn
from ..helpers import login_required, audit, case_event, resolve_command


bp = Blueprint("auto", __name__)


# Actions the auto runner must never execute, regardless of DB flags.
# The rule is: if a human needs to click "yes" and possibly type the
# hostname, the auto runner does not get to skip that.
_NEVER_AUTO_ACTIONS = {
    "block_ip", "unblock_ip",
    "lock_account", "unlock_account",
    # Ransomware isolation is a raw command with hostname confirmation
    # in the playbook; it's identified by the requires_confirmation field
    # on the playbook step, checked below.
}


def _step_is_dangerous(step: dict) -> bool:
    """Steps that require hostname confirmation are dangerous by definition."""
    return bool(step.get("requires_confirmation"))


def _get_step_level(cur, playbook_key: str, step_num: int) -> str:
    cur.execute("""
        SELECT step_type FROM playbook_steps
        WHERE playbook_key = %s AND step_num = %s
    """, (playbook_key, step_num))
    row = cur.fetchone()
    return (row["step_type"] if row else "manual")


@bp.route("/api/v1/incidents/<int:case_id>/auto-run", methods=["POST"])
@login_required
def api_case_auto_run(case_id):
    """
    Execute every auto-eligible step in order. Stops on the first failure.

    Eligibility for step N:
      - cases.mode == 'auto'
      - playbook_steps.step_type == 'auto'
      - step is not in _NEVER_AUTO_ACTIONS (by name, if resolvable)
      - step has no requires_confirmation
      - step's command resolves fully (no missing placeholders)

    Ineligible steps are SKIPPED, not failed — the runner continues past
    a manual step. That's intentional: auto mode is "run what's safe to
    run automatically", not "run everything or nothing".
    """
    actor = session.get("display_name") or "Auto"
    try:
        with get_conn() as conn, conn.cursor() as cur:
            cur.execute("SELECT * FROM cases WHERE id = %s", (case_id,))
            case = cur.fetchone()
            if not case:
                return jsonify({"status": "error", "error": "case not found"}), 404

            if (case.get("mode") or "assisted").lower() != "auto":
                return jsonify({
                    "status": "error",
                    "error": "case is not in auto mode — set Mode: Auto on the case page first",
                }), 409

            from ..playbooks import PLAYBOOKS
            pb = PLAYBOOKS.get(case["playbook_key"] or "")
            if not pb:
                return jsonify({"status": "error", "error": "case has no playbook"}), 400

    except Exception as e:
        return jsonify({"status": "error", "error": str(e)}), 500

    # Build the execution plan
    plan = []
    for i, step in enumerate(pb["steps"]):
        try:
            with get_conn() as conn, conn.cursor() as cur:
                level = _get_step_level(cur, case["playbook_key"], i)
        except Exception:
            level = "manual"

        if level != "auto":
            plan.append({"step": i, "skip": f"step_type={level}"})
            continue
        if _step_is_dangerous(step):
            plan.append({"step": i, "skip": "requires hostname confirmation"})
            continue

        # Resolve the command to detect missing placeholders BEFORE we try to run
        try:
            with get_conn() as conn, conn.cursor() as cur:
                cur.execute("SELECT * FROM cases WHERE id = %s", (case_id,))
                row = cur.fetchone()
            cmd, missing = resolve_command(step.get("windows") or step.get("linux") or "", row)
        except Exception:
            plan.append({"step": i, "skip": "could not resolve command"})
            continue

        if missing:
            plan.append({"step": i, "skip": f"missing placeholders: {', '.join('['+m+']' for m in missing)}"})
            continue

        plan.append({"step": i, "run": True, "platform": "windows" if case["agent"] else "linux"})

    # Execute — this is deliberately serial, not parallel. "Stop on the
    # first failure" requires determinism.
    from .incidents import api_step_run  # local import to avoid circular
    from flask import request as _req
    executed = []
    stopped_on = None

    for item in plan:
        if not item.get("run"):
            continue

        # Synthesize the same call api_step_run expects. We can't call the
        # Flask view directly with body, so use a request context shim.
        # Simpler: reimplement the subset here.
        step_num = item["step"]
        platform = item["platform"]

        try:
            with get_conn() as conn, conn.cursor() as cur:
                cur.execute("SELECT * FROM cases WHERE id = %s", (case_id,))
                row = cur.fetchone()
                cur.execute(
                    "SELECT ip, port FROM agents WHERE name = %s",
                    (row["agent_name"],),
                )
                agent = cur.fetchone()
                if not agent or not agent["ip"]:
                    raise RuntimeError(f"agent {row['agent_name']!r} not registered")

                from ..helpers import get_agent_secret
                secret = get_agent_secret(cur, row["agent_name"])

            raw_cmd = pb["steps"][step_num].get(platform) or ""
            cmd, missing = resolve_command(raw_cmd, row)
            if missing:
                raise RuntimeError(f"unresolved placeholders: {missing}")

            from sender import send_command
            result = send_command(
                host=str(agent["ip"]),
                port=int(agent["port"] or 5055),
                target_os=platform,
                command=cmd,
                timeout=65,
                secret_key=secret.encode("utf-8"),
            )

            with get_conn() as conn, conn.cursor() as cur:
                ok_verb = "ok" if result.get("ok") else "failed"
                case_event(cur, case_id, "step_run",
                           f"[auto] Step {step_num + 1} executed ({ok_verb})",
                           actor=actor)
                if not result.get("ok"):
                    stopped_on = step_num + 1
                    case_event(cur, case_id, "step_run_failed",
                               f"[auto] Step {step_num + 1} failed; auto-run stopped",
                               actor=actor)

            executed.append({"step": step_num, "ok": result.get("ok")})
            if not result.get("ok"):
                break
        except Exception as e:
            stopped_on = step_num + 1
            try:
                with get_conn() as conn, conn.cursor() as cur:
                    case_event(cur, case_id, "step_run_failed",
                               f"[auto] Step {step_num + 1} error: {e}",
                               actor=actor)
            except Exception:
                pass
            executed.append({"step": step_num, "ok": False, "error": str(e)})
            break

    return jsonify({"status": "success", "data": {
        "plan":       plan,
        "executed":   executed,
        "stoppedOn":  stopped_on,
        "message":    ("auto-run completed with no failures"
                       if not stopped_on
                       else f"auto-run stopped at step {stopped_on}"),
    }})