"""Playbook definitions and step-action hints."""
import os as _os
PLAYBOOK_BACKEND_IP = _os.getenv("PLAYBOOK_BACKEND_IP", "192.168.244.131")
PLAYBOOK_GATEWAY_IP = _os.getenv("PLAYBOOK_GATEWAY_IP", "192.168.244.1")

THREAT_TO_PLAYBOOK = {
    "Brute Force":          "bruteforce",
    "Privilege Escalation": "privilege",
    "File Integrity":       "fileintegrity",
    "Ransomware":           "ransomware",
}

PLAYBOOK_TOTAL_STEPS = {
    "bruteforce":    7,
    "privilege":     7,
    "fileintegrity": 7,
    "ransomware":    7,
}

CASE_STATUSES = {
    "open", "investigating", "containing",
    "contained", "resolved", "false-positive",
}

# Steps that could be automated (currently informational only)
_STEP_ACTIONS = {
    ("bruteforce", 0): {
        "action": {"name": "block_ip",       "args": {"ip": "{source_ip}"}},
        "undo":   {"name": "unblock_ip",     "args": {"ip": "{source_ip}"}},
        "timeout": 30,
    },
    ("bruteforce", 1): {
        "action": {"name": "lock_account",   "args": {"username": "{target_user}"}},
        "undo":   {"name": "unlock_account", "args": {"username": "{target_user}"}},
        "timeout": 30,
    },
    ("bruteforce", 2): {
        "action": {"name": "collect_auth_logs", "args": {"since_minutes": 120}},
        "undo":   None,
        "timeout": 60,
    },
    ("ransomware", 1): {
        "action": {"name": "list_processes",   "args": {"top_n": 20}},
        "undo":   None,
        "timeout": 20,
    },
    ("ransomware", 2): {
        "action": {"name": "list_connections", "args": {}},
        "undo":   None,
        "timeout": 20,
    },
    ("ransomware", 4): {
        "action": {"name": "block_ip",         "args": {"ip": "{source_ip}"}},
        "undo":   {"name": "unblock_ip",       "args": {"ip": "{source_ip}"}},
        "timeout": 30,
    },
}


def get_step_action(playbook_key: str, step_num: int):
    return _STEP_ACTIONS.get((playbook_key, step_num))


PLAYBOOKS = {
    "ransomware": {
        "name": "Ransomware Analysis & Response Guide",
        "steps": [
            {"title": "Isolate the affected system",
             "plain": "Block all inbound and outbound traffic EXCEPT to the ZeroRespond backend and the lab gateway, so you can still control the host and the response stays reversible. Undo with the matching '-D' rules when containment is complete.",
             "linux": (
                 "sudo iptables -I OUTPUT -d {backend_ip} -j ACCEPT\n"
                 "sudo iptables -I OUTPUT -d {gateway_ip} -j ACCEPT\n"
                 "sudo iptables -I INPUT -s {backend_ip} -j ACCEPT\n"
                 "sudo iptables -I INPUT -s {gateway_ip} -j ACCEPT\n"
                 "sudo iptables -A OUTPUT -j DROP\n"
                 "sudo iptables -A INPUT -j DROP"
             ),
             "windows": (
                 'New-NetFirewallRule -DisplayName "ZR-Isolate-Allow-Backend" '
                 '-Direction Outbound -RemoteAddress {backend_ip} -Action Allow\n'
                 'New-NetFirewallRule -DisplayName "ZR-Isolate-Allow-Gateway" '
                 '-Direction Outbound -RemoteAddress {gateway_ip} -Action Allow\n'
                 'New-NetFirewallRule -DisplayName "ZR-Isolate-Block-Out" '
                 '-Direction Outbound -Action Block'
             ),
             "undo_linux": (
                 "sudo iptables -D OUTPUT -j DROP\n"
                 "sudo iptables -D INPUT -j DROP\n"
                 "sudo iptables -D INPUT -s {gateway_ip} -j ACCEPT\n"
                 "sudo iptables -D INPUT -s {backend_ip} -j ACCEPT\n"
                 "sudo iptables -D OUTPUT -d {gateway_ip} -j ACCEPT\n"
                 "sudo iptables -D OUTPUT -d {backend_ip} -j ACCEPT"
             ),
             "undo_windows": (
                 'Remove-NetFirewallRule -DisplayName "ZR-Isolate-Block-Out"\n'
                 'Remove-NetFirewallRule -DisplayName "ZR-Isolate-Allow-Gateway"\n'
                 'Remove-NetFirewallRule -DisplayName "ZR-Isolate-Allow-Backend"'
             ),
             "requires_confirmation": "{agent_name}",
             "expected": "The affected system can still talk to the ZeroRespond backend and the gateway; all other traffic is dropped. Undo restores full network access."},
        ],
    },
    "bruteforce": {
        "name": "Brute Force Response Guide",
        "steps": [
            {"title": "Block the attacking source",
             "plain": "Block the source address responsible for the repeated authentication attempts.",
             "linux": "sudo iptables -I INPUT -s [ATTACKER_IP] -j DROP",
             "windows": 'New-NetFirewallRule -DisplayName "Block Brute Force" -Direction Inbound -RemoteAddress [ATTACKER_IP] -Action Block',
             "expected": "Further authentication attempts from the identified source are blocked."},
            {"title": "Protect targeted accounts",
             "plain": "Lock accounts receiving excessive failed login attempts.",
             "linux": "sudo passwd -l [username]",
             "windows": "Disable-ADAccount -Identity [username]",
             "expected": "Targeted accounts are protected from further access."},
            {"title": "Review authentication logs",
             "plain": "Determine which accounts were targeted and whether any successful login occurred.",
             "linux": "grep 'Failed password' /var/log/auth.log | tail -100\ngrep 'Accepted' /var/log/auth.log | tail -50",
             "windows": 'Get-WinEvent -FilterHashtable @{LogName="Security";Id=4624,4625} -MaxEvents 100',
             "expected": "You know which accounts were targeted and whether successful authentication occurred."},
            {"title": "Reset affected credentials",
             "plain": "Reset credentials for accounts that were targeted or successfully accessed.",
             "linux": "sudo passwd [username]",
             "windows": "Set-ADAccountPassword -Identity [username] -Reset",
             "expected": "Affected accounts have new credentials."},
            {"title": "Strengthen authentication controls",
             "plain": "Review lockout and authentication controls to reduce the chance of repeated attacks.",
             "linux": "sudo systemctl enable fail2ban --now",
             "windows": "Set-ADDefaultDomainPasswordPolicy -LockoutThreshold 5 -LockoutDuration 00:30:00",
             "expected": "The environment has stronger controls against repeated authentication attempts."},
            {"title": "Document and close",
             "plain": "Record the attack source, affected accounts, successful logins, actions taken, and final outcome.",
             "linux": "# Complete incident notes and close when verified",
             "windows": "# Complete incident notes and close when verified",
             "expected": "The incident has a complete response record."},
            {"title": "Verify and close the case",
             "plain": "Confirm repeated authentication attempts have stopped and the response record is complete.",
             "linux": "# Review recent authentication events",
             "windows": "# Review recent Security events",
             "expected": "No continued brute force activity is observed and the case is ready to close."},
        ],
    },
    "privilege": {
        "name": "Privilege Escalation Response Guide",
        "steps": [
            {"title": "Identify the account and command",
             "plain": "Confirm which account performed the unexpected administrative action.",
             "linux": "last -F [username]\nhistory | tail -50",
             "windows": 'Get-WinEvent -FilterHashtable @{LogName="Security";Id=4688} -MaxEvents 100',
             "expected": "The account, command, time, and system are identified."},
            {"title": "Preserve relevant evidence",
             "plain": "Save authentication, process, and system logs before changing the account.",
             "linux": "cp /var/log/auth.log /tmp/auth_evidence.log\nps aux > /tmp/processes.txt",
             "windows": "Get-WinEvent -LogName Security -MaxEvents 500 | Export-Csv security_events.csv",
             "expected": "Relevant evidence is preserved."},
            {"title": "Restrict suspicious access",
             "plain": "Temporarily remove elevated access or lock the account if the activity is not authorised.",
             "linux": "sudo passwd -l [username]",
             "windows": "Disable-ADAccount -Identity [username]",
             "expected": "The suspicious account can no longer perform additional privileged actions."},
            {"title": "Check for persistence",
             "plain": "Look for newly created admin accounts, scheduled tasks, services, startup entries.",
             "linux": "getent group sudo\nsystemctl list-unit-files --state=enabled",
             "windows": "Get-LocalGroupMember Administrators\nGet-ScheduledTask",
             "expected": "No unauthorised persistence remains, or suspicious persistence is documented."},
            {"title": "Restore approved privileges",
             "plain": "Remove unauthorised privilege changes and restore the account to its approved role.",
             "linux": "# Remove unauthorised group membership and restore approved access",
             "windows": "# Remove unauthorised group membership and restore approved access",
             "expected": "The account has only its approved permissions."},
            {"title": "Document and close",
             "plain": "Record the escalation path, evidence, containment actions, and final determination.",
             "linux": "# Complete incident notes and close when verified",
             "windows": "# Complete incident notes and close when verified",
             "expected": "The privilege escalation incident is fully documented."},
            {"title": "Verify and close the case",
             "plain": "Confirm approved access is restored and the incident record is complete.",
             "linux": "# Verify approved privileges",
             "windows": "# Verify approved privileges",
             "expected": "Approved access is confirmed and the case is ready to close."},
        ],
    },
    "fileintegrity": {
        "name": "File Integrity Management Response Guide",
        "steps": [
            {"title": "Identify the changed files",
             "plain": "Review the file integrity alert and identify which protected files changed.",
             "linux": "stat [FILE]\nls -l [FILE]",
             "windows": "Get-Item [FILE] | Format-List *",
             "expected": "The changed files and timestamps are identified."},
            {"title": "Preserve evidence",
             "plain": "Capture the current file state, relevant logs, and the account responsible.",
             "linux": "sha256sum [FILE] > /tmp/file_hash.txt\ncp /var/log/auth.log /tmp/auth_evidence.log",
             "windows": "Get-FileHash [FILE] -Algorithm SHA256 | Out-File file_hash.txt",
             "expected": "The original change and supporting evidence are recorded."},
            {"title": "Determine whether the change was authorised",
             "plain": "Compare the change with approved maintenance, deployment, or admin activity.",
             "linux": "# Compare timestamps with approved maintenance records",
             "windows": "# Compare timestamps with approved maintenance records",
             "expected": "The change is classified as authorised or suspicious."},
            {"title": "Contain suspicious activity",
             "plain": "If the change is unauthorised, restrict the responsible account or process.",
             "linux": "sudo passwd -l [username]",
             "windows": "Disable-ADAccount -Identity [username]",
             "expected": "Further unauthorised changes are prevented while investigation continues."},
            {"title": "Restore the approved file state",
             "plain": "Restore the affected configuration from a known-good source.",
             "linux": "cp /backup/approved/[FILE] [FILE]",
             "windows": "# Restore the approved file version from your configuration backup",
             "expected": "The protected file matches the approved configuration."},
            {"title": "Document and close",
             "plain": "Record the changed files, authorisation decision, evidence, corrective action, and final outcome.",
             "linux": "# Complete incident notes and close when verified",
             "windows": "# Complete incident notes and close when verified",
             "expected": "The file integrity incident is fully documented."},
            {"title": "Verify system stability and close",
             "plain": "Monitor the protected files after restoration to confirm no unexpected changes recur.",
             "linux": "# Verify file hashes and monitor for additional changes",
             "windows": "# Verify file hashes and monitor for additional changes",
             "expected": "The approved file state remains stable and the case is ready to close."},
        ],
    },
}


PLAYBOOK_DESCRIPTIONS = {
    "ransomware":    "Analyse ransomware activity, preserve evidence, contain the attack, block malicious connections, and recover safely.",
    "bruteforce":    "Block repeated authentication attempts, protect targeted accounts, review authentication logs, and strengthen controls.",
    "privilege":     "Investigate unexpected administrative activity, preserve evidence, restrict suspicious access, and restore approved privileges.",
    "fileintegrity": "Identify protected-file changes, determine whether they were authorised, restore approved state, and document the outcome.",
}


def playbook_description(key: str) -> str:
    return PLAYBOOK_DESCRIPTIONS.get(key, "Structured response procedure.")