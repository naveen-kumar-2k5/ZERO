-- ─────────────────────────────────────────────────────
-- ZeroRespond — auto-mode gating + notification settings.
--
-- 005 is an EVOLUTION of playbook_steps, not a recreation. The table
-- already exists from 001 with:
--   step_type CHECK (step_type IN ('manual','assisted'))
--   action_required_unless_manual CHECK (step_type='manual' OR action IS NOT NULL)
-- Both constraints need to change for 'auto' to work:
--   - widen step_type to include 'auto'
--   - drop action_required_unless_manual (the "action" is in PLAYBOOKS
--     now, not in the DB; requiring it here blocks the seed)
--
-- Idempotent: safe to re-run.
-- ─────────────────────────────────────────────────────
BEGIN;

-- 1) Widen step_type to allow 'auto'
ALTER TABLE playbook_steps
  DROP CONSTRAINT IF EXISTS playbook_steps_step_type_check;

ALTER TABLE playbook_steps
  ADD CONSTRAINT playbook_steps_step_type_check
  CHECK (step_type IN ('manual', 'assisted', 'auto'));

-- 2) Drop the constraint that requires `action` to be non-null
ALTER TABLE playbook_steps
  DROP CONSTRAINT IF EXISTS action_required_unless_manual;

-- 3) Seed the per-step levels.
--    Everything that mutates state stays 'assisted'.
--    Read-only collectors and safe lookups get 'auto'.
--    Dangerous steps (block_ip, lock_account, isolation) get 'assisted'
--    AND are hard-coded in src/routes/auto.py so a DB change can't flip
--    them to auto.
INSERT INTO playbook_steps (playbook_key, step_num, step_type)
VALUES
    -- Ransomware: isolation is assisted (hostname confirm), the rest
    -- of the read-only / non-destructive steps are assisted or manual.
    ('ransomware',    0, 'assisted'),
    ('ransomware',    1, 'assisted'),
    ('ransomware',    2, 'assisted'),
    ('ransomware',    3, 'assisted'),
    ('ransomware',    4, 'assisted'),
    ('ransomware',    5, 'manual'),
    ('ransomware',    6, 'manual'),
    -- Brute force: block_ip and lock_account are assisted (dangerous),
    -- collect_auth_logs is the only auto step.
    ('bruteforce',    0, 'assisted'),
    ('bruteforce',    1, 'assisted'),
    ('bruteforce',    2, 'auto'),
    ('bruteforce',    3, 'assisted'),
    ('bruteforce',    4, 'assisted'),
    ('bruteforce',    5, 'manual'),
    ('bruteforce',    6, 'manual'),
    -- Privilege escalation: steps 0, 1, 3 are read-only collectors.
    ('privilege',     0, 'auto'),
    ('privilege',     1, 'auto'),
    ('privilege',     2, 'assisted'),
    ('privilege',     3, 'auto'),
    ('privilege',     4, 'assisted'),
    ('privilege',     5, 'manual'),
    ('privilege',     6, 'manual'),
    -- File integrity: steps 0, 1 are read-only.
    ('fileintegrity', 0, 'auto'),
    ('fileintegrity', 1, 'auto'),
    ('fileintegrity', 2, 'manual'),
    ('fileintegrity', 3, 'assisted'),
    ('fileintegrity', 4, 'assisted'),
    ('fileintegrity', 5, 'manual'),
    ('fileintegrity', 6, 'manual')
ON CONFLICT (playbook_key, step_num)
DO UPDATE SET step_type = EXCLUDED.step_type;

-- 4) Notification settings columns
ALTER TABLE settings
  ADD COLUMN IF NOT EXISTS notify_enabled            BOOLEAN NOT NULL DEFAULT FALSE,
  ADD COLUMN IF NOT EXISTS notify_min_severity       TEXT    NOT NULL DEFAULT 'high',
  ADD COLUMN IF NOT EXISTS notify_smtp_host          TEXT    DEFAULT '',
  ADD COLUMN IF NOT EXISTS notify_smtp_port          INTEGER DEFAULT 587,
  ADD COLUMN IF NOT EXISTS notify_smtp_user          TEXT    DEFAULT '',
  ADD COLUMN IF NOT EXISTS notify_smtp_pass          TEXT    DEFAULT '',
  ADD COLUMN IF NOT EXISTS notify_smtp_tls           BOOLEAN NOT NULL DEFAULT TRUE,
  ADD COLUMN IF NOT EXISTS notify_from_addr          TEXT    DEFAULT '',
  ADD COLUMN IF NOT EXISTS notify_to_addrs           TEXT    DEFAULT '',
  ADD COLUMN IF NOT EXISTS notify_escalate_after_min INTEGER DEFAULT 30;

-- 5) Notification audit table
CREATE TABLE IF NOT EXISTS case_notifications (
    id          BIGSERIAL PRIMARY KEY,
    case_id     BIGINT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    channel     TEXT NOT NULL,
    kind        TEXT NOT NULL,
    to_addrs    TEXT,
    subject     TEXT,
    ok          BOOLEAN NOT NULL,
    error       TEXT,
    sent_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS ix_case_notifications_case
    ON case_notifications (case_id, sent_at DESC);

COMMIT;