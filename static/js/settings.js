// ZeroRespond — Settings page JS.
// Loaded by templates/settings.html via <script src="…/js/settings.js">.
// All settings-page behaviour lives here. No inline JS in the template.

function refreshIcons(root = document) {
  if (!window.lucide || !lucide.createIcons) return;
  const target = root && typeof root.querySelectorAll === 'function' ? root : document;
  lucide.createIcons({ root: target, attrs: { 'stroke-width': 1.9 } });
}
document.addEventListener('DOMContentLoaded', refreshIcons);

function tickClock() {
  const ist = new Date(new Date().toLocaleString('en-US', { timeZone: 'Asia/Kolkata' }));
  const p = n => String(n).padStart(2, '0');
  const el = document.getElementById('live-time');
  if (el) el.textContent =
    `${p(ist.getHours())}:${p(ist.getMinutes())}:${p(ist.getSeconds())} IST`;
}
tickClock(); setInterval(tickClock, 1000);

// ── Channel selector ──────────────────────────────────
// Shows/hides the webhook block vs. the SMTP block depending on the
// currently selected channel. Called on page load and on dropdown change.
function onNotifyChannelChange() {
  const chanEl = document.getElementById('s-notify-channel');
  if (!chanEl) return;
  const channel = chanEl.value;

  const webhook = document.getElementById('notify-webhook-fields');
  const smtp    = document.getElementById('notify-smtp-fields');
  const hint    = document.getElementById('webhook-hint');

  if (webhook) webhook.style.display = (channel === 'slack' || channel === 'teams') ? 'block' : 'none';
  if (smtp)    smtp.style.display    = (channel === 'smtp'  || channel === 'gmail')  ? 'block' : 'none';

  if (hint) {
    if (channel === 'slack') {
      hint.innerHTML = 'Slack: in the target channel, choose <em>Apps → Add apps</em>, ' +
                       'add “Incoming Webhooks”, create one for the channel, then paste the URL here.';
    } else if (channel === 'teams') {
      hint.innerHTML = 'Teams: channel → <em>⋯ → Connectors → Incoming Webhook → Configure</em>, ' +
                       'name it, then paste the URL here.';
    } else {
      hint.textContent = '';
    }
  }

  // Gmail convenience — prefill SMTP defaults if empty
  if (channel === 'gmail') {
    const hostEl = document.getElementById('s-smtp-host');
    const portEl = document.getElementById('s-smtp-port');
    if (hostEl && !hostEl.value) hostEl.value = 'smtp.gmail.com';
    if (portEl && !portEl.value) portEl.value = '587';
  }

  if (webhook) refreshIcons(webhook);
  if (smtp)    refreshIcons(smtp);
}

// ── Load ──────────────────────────────────────────────
async function loadSettings() {
  try {
    const r = await fetch('/api/v1/settings', { cache: 'no-store' });
    const body = await r.json();
    if (!r.ok || body.status !== 'success') throw new Error(body.error || 'Failed');
    fillForm(body.data);
  } catch (err) {
    const eb = document.getElementById('error-banner');
    if (eb) {
      eb.textContent = 'Could not load settings: ' + err.message;
      eb.style.display = 'block';
    }
  }
}

// Defensive field setter: no-op if the element isn't in the DOM.
function _setVal(id, val) {
  const el = document.getElementById(id);
  if (el) el.value = val;
}

function fillForm(s) {
  _setVal('s-orgname',   s.orgName  || '');
  _setVal('s-orgtype',   s.orgType  || 'Educational Institution');
  _setVal('s-city',      s.city     || '');
  _setVal('s-state',     s.state    || '');
  _setVal('s-dponame',   s.dpoName  || '');
  _setVal('s-dpoemail',  s.dpoEmail || '');
  _setVal('s-dpophone',  s.dpoPhone || '');
  _setVal('s-dpdpid',    s.dpdpId   || '');
  _setVal('s-autoreport', s.autoreport || 'prompt');

  // Notifications
  _setVal('s-notify-channel',      s.notifyChannel || 'none');
  _setVal('s-notify-webhook-url',  s.notifyWebhookUrl || '');
  _setVal('s-notify-min-sev',      s.notifyMinSeverity || 'high');
  _setVal('s-escalate',            s.notifyEscalateAfterMin || 30);
  _setVal('s-smtp-host',           s.notifySmtpHost || '');
  _setVal('s-smtp-port',           s.notifySmtpPort || 587);
  _setVal('s-smtp-user',           s.notifySmtpUser || '');
  _setVal('s-from-addr',           s.notifyFromAddr || '');
  _setVal('s-to-addrs',            s.notifyToAddrs || '');
  // Password is never prefilled; empty means "keep existing on save"
  _setVal('s-smtp-pass',           '');

  onNotifyChannelChange();

  // Sync sidebar org name
  const sbOrg = document.getElementById('sb-org');
  if (sbOrg && s.orgName) {
    sbOrg.innerHTML = '<i data-lucide="landmark" class="ui-icon"></i> ' + escapeHtml(s.orgName);
    refreshIcons(sbOrg);
  }

  // Last-saved timestamp
  if (s.updatedAt) {
    const t = new Date(s.updatedAt).toLocaleString('en-IN', { timeZone: 'Asia/Kolkata' });
    const ua = document.getElementById('updated-at');
    if (ua) ua.textContent = 'Last saved: ' + t + ' IST';
  }
}

async function reloadSettings() {
  await loadSettings();
  const c = document.getElementById('save-confirm');
  if (c) c.style.display = 'none';
  const r = document.getElementById('test-notify-result');
  if (r) r.textContent = '';
}

// ── Save ──────────────────────────────────────────────
// Defensive getter: returns '' if the field is missing, so a partial
// template never crashes the whole save.
function _getVal(id) {
  const el = document.getElementById(id);
  return el ? el.value : '';
}
function _getInt(id, fallback) {
  const n = parseInt(_getVal(id), 10);
  return Number.isFinite(n) ? n : fallback;
}

async function saveSettings() {
  const channel = _getVal('s-notify-channel') || 'none';

  const body = {
    orgName:    _getVal('s-orgname').trim(),
    orgType:    _getVal('s-orgtype'),
    city:       _getVal('s-city').trim(),
    state:      _getVal('s-state').trim(),
    dpoName:    _getVal('s-dponame').trim(),
    dpoEmail:   _getVal('s-dpoemail').trim(),
    dpoPhone:   _getVal('s-dpophone').trim(),
    dpdpId:     _getVal('s-dpdpid').trim(),
    autoreport: _getVal('s-autoreport'),

    notifyChannel:          channel,
    notifyMinSeverity:      _getVal('s-notify-min-sev') || 'high',
    notifyEscalateAfterMin: _getInt('s-escalate', 30),
  };

  if (channel === 'slack' || channel === 'teams') {
    body.notifyWebhookUrl = _getVal('s-notify-webhook-url').trim();
    if (!body.notifyWebhookUrl) {
      alert('Please paste the incoming webhook URL for ' + channel + '.');
      return;
    }
  }

  if (channel === 'smtp' || channel === 'gmail') {
    body.notifySmtpHost = _getVal('s-smtp-host').trim();
    body.notifySmtpPort = _getInt('s-smtp-port', 587);
    body.notifySmtpUser = _getVal('s-smtp-user').trim();
    body.notifySmtpTls  = true;
    body.notifyFromAddr = _getVal('s-from-addr').trim();
    body.notifyToAddrs  = _getVal('s-to-addrs').trim();
    if (!body.notifySmtpHost || !body.notifyToAddrs) {
      alert('Please fill SMTP host and at least one recipient.');
      return;
    }
    const newPass = _getVal('s-smtp-pass');
    if (newPass) body.notifySmtpPass = newPass;   // empty → leave existing
  }

  if (!body.orgName || !body.city || !body.state || !body.dpoName || !body.dpoEmail) {
    alert('Please fill all required fields (marked with *).');
    return;
  }

  const btn  = document.getElementById('save-btn');
  const orig = btn ? btn.innerHTML : 'Save';
  if (btn) {
    btn.disabled = true;
    btn.innerHTML = '<span class="spin"></span> Saving…';
  }

  try {
    const r = await fetch('/api/v1/settings', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    const resp = await r.json();
    if (!r.ok || resp.status !== 'success') throw new Error(resp.error || 'Failed');

    fillForm(resp.data);
    const c = document.getElementById('save-confirm');
    if (c) {
      c.style.display = 'inline';
      refreshIcons(c);
      setTimeout(() => { c.style.display = 'none'; }, 3000);
    }
  } catch (err) {
    alert('Could not save settings: ' + err.message);
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.innerHTML = orig;
      refreshIcons(btn);
    }
  }
}

// ── Test notification ─────────────────────────────────
async function testNotification() {
  const btn = document.getElementById('test-notify-btn');
  const res = document.getElementById('test-notify-result');
  if (!btn || !res) return;

  btn.disabled = true;
  const orig = btn.innerHTML;
  btn.innerHTML = '<span class="spin"></span> Sending…';
  res.textContent = '';
  res.style.color = 'var(--text-3)';

  try {
    const r = await fetch('/api/v1/settings/test-notification', { method: 'POST' });
    const body = await r.json();
    if (!r.ok || body.status !== 'success') throw new Error(body.error || 'Failed');
    res.style.color = 'var(--c-low)';
    res.textContent = `✓ sent via ${body.data.channel}`;
  } catch (err) {
    res.style.color = 'var(--c-critical)';
    res.textContent = `✗ ${err.message}`;
  } finally {
    btn.disabled = false;
    btn.innerHTML = orig;
    refreshIcons(btn);
  }
}

function notImplemented(name) {
  alert(
    name + ' — this page is reserved for a future release.\n\n' +
    'The Settings page persists the fields used by the report generator. ' +
    'Users and Integration configuration are out of scope for the current demo.'
  );
}

function escapeHtml(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

// ── Boot ─────────────────────────────────────────────
loadSettings();