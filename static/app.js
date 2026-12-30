/* AuthNexus browser client. All dashboard values come from authenticated API responses. */
const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];
const state = { mode: 'login', user: null, dashboard: null, admin: null, pendingEmail: '' };
const cookieValue = name => document.cookie.split('; ').find(part => part.startsWith(name + '='))?.slice(name.length + 1) || '';
const esc = value => String(value ?? '').replace(/[&<>"']/g, char => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[char]));
const prettyTime = value => { const d = new Date(value); if (Number.isNaN(d.getTime())) return 'Unknown'; const diff = Math.max(0, Date.now() - d); if (diff < 60000) return 'Just now'; if (diff < 3600000) return `${Math.floor(diff/60000)}m ago`; if (diff < 86400000) return `${Math.floor(diff/3600000)}h ago`; return d.toLocaleDateString([], {month:'short', day:'numeric'}); };
const dateLabel = value => new Date(value).toLocaleDateString([], {weekday:'long', month:'long', day:'numeric'}).toUpperCase();
async function api(path, options = {}) {
  const headers = {'Content-Type':'application/json', ...(options.headers || {})};
  if (options.method && options.method !== 'GET') headers['X-CSRF-Token'] = decodeURIComponent(cookieValue('authnexus_csrf'));
  const response = await fetch(path, {...options, headers, credentials:'same-origin'});
  if (response.status === 204) return null;
  const body = await response.json().catch(() => ({}));
  if (!response.ok) { const detail = body.detail; const message = typeof detail === 'string' ? detail : detail?.message || (Array.isArray(detail) ? detail.map(x => x.msg).join('. ') : `Request failed (${response.status})`); throw new Error(message); }
  return body;
}
function feedback(message = '', error = false) { const el = $('#auth-feedback'); el.textContent = message; el.classList.toggle('error', error); }
function showMode(mode) {
  state.mode = mode; $('#auth-tabs').classList.toggle('hidden', mode === 'twofa'); $('#twofa-panel').classList.toggle('hidden', mode !== 'twofa'); $('#auth-form').classList.toggle('hidden', mode === 'twofa');
  if (mode !== 'twofa') { $('#auth-title').textContent = mode === 'login' ? 'Welcome back' : 'Create your account'; $('#auth-subtitle').textContent = mode === 'login' ? 'Sign in to your secure workspace.' : 'Start with a stronger layer of identity security.'; $$('.tab').forEach(tab => tab.classList.toggle('active', tab.dataset.mode === mode)); $('#password').autocomplete = mode === 'login' ? 'current-password' : 'new-password'; $('#password').placeholder = mode === 'login' ? 'Enter your password' : 'Create a strong password'; $('#password-label').firstChild.textContent = mode === 'login' ? 'Password' : 'Create password'; $('#login-options').classList.toggle('hidden', mode !== 'login'); $('#submit-auth span').textContent = mode === 'login' ? 'Sign in securely' : 'Create secure account'; $('#strength-wrap').classList.toggle('hidden', mode !== 'register'); }
  feedback(''); $('#resend-verification').classList.toggle('hidden', mode !== 'login');
}
function localStrength(password) {
  const checks = [password.length >= 12, password.length <= 128, /[a-z]/.test(password), /[A-Z]/.test(password), /\d/.test(password), /[^A-Za-z0-9]/.test(password)];
  const score = password ? Math.min(4, Math.floor(checks.filter(Boolean).length * 4 / 6)) : 0;
  const meter = $('.strength-meter'); meter.dataset.score = score; const labels = ['Use 12+ characters with mixed types','Needs more variety','Getting stronger','Strong password','Excellent password']; $('#strength-label').textContent = labels[score];
}
function showDashboard(user) {
  state.user = user; document.body.classList.add('logged-in'); $('#auth-view').classList.add('hidden'); $('#dashboard-view').classList.remove('hidden');
  const email = user.email || 'Account'; $('#side-email').textContent = email; $('#side-role').textContent = user.role === 'admin' ? 'PLATFORM ADMIN' : 'SECURE ACCOUNT'; $('#avatar').textContent = email[0].toUpperCase(); $('#top-avatar').textContent = email[0].toUpperCase(); $('#admin-nav').classList.toggle('hidden', user.role !== 'admin'); $('#dash-date').textContent = dateLabel(new Date());
  loadDashboard();
}
function eventMarkup(event) {
  const icon = event.kind?.includes('login') ? '↗' : event.kind?.includes('2fa') ? '◇' : event.kind?.includes('session') ? '▣' : event.kind?.includes('password') ? '⌑' : '•';
  return `<div class="event-row"><div class="event-mark ${esc(event.severity)}">${icon}</div><div class="event-copy"><b>${esc(event.title)}</b><span>${esc(event.detail || event.email || 'Account security event')}</span></div><time class="event-time">${esc(prettyTime(event.created_at))}</time></div>`;
}
function renderDashboard(data) {
  state.dashboard = data; $('#score-value').textContent = data.score; $('#score-ring .ring-progress').style.strokeDashoffset = 163.4 * (1 - data.score / 100); $('#score-status').textContent = data.score >= 80 ? 'Strong account protection' : data.score >= 60 ? 'Protection can improve' : 'Action recommended'; $('#score-grade').textContent = data.score >= 80 ? 'STRONG' : data.score >= 60 ? 'GOOD' : 'NEEDS ACTION'; $('#active-sessions').textContent = data.active_sessions; $('#nav-session-count').textContent = data.active_sessions; $('#failed-signins').textContent = data.failed_signins_7d;
  const max = Math.max(1, ...data.chart.map(item => item.count)); $('#activity-chart .chart-bars').innerHTML = data.chart.map(item => `<div class="bar-column"><i style="height:${item.count ? Math.max(5, item.count / max * 100) : 2}%"></i><span>${item.count}</span></div>`).join(''); $('#chart-days').innerHTML = data.chart.map(item => `<span>${esc(item.day)}</span>`).join('');
  const failedMax = Math.max(1, ...(data.failed_chart || []).map(item => item.count)); $('#failed-chart').innerHTML = (data.failed_chart || []).map(item => `<i style="height:${Math.max(3, item.count / failedMax * 23)}px"></i>`).join('');
  $('#recommendations').innerHTML = data.recommendations.length ? data.recommendations.map(rec => `<div class="recommendation"><div class="rec-icon">${rec.kind === 'totp' ? '◇' : rec.kind === 'verify' ? '✉' : '▣'}</div><div class="rec-copy"><b>${esc(rec.title)}</b><span>${esc(rec.text)}</span></div><button data-recommend="${esc(rec.kind)}">${esc(rec.action)}</button></div>`).join('') : '<div class="recommendations-empty">✓ &nbsp;Your account is in good shape. No open recommendations.</div>';
  const events = data.events; $('#recent-events').innerHTML = events.length ? events.slice(0,4).map(eventMarkup).join('') : '<div class="empty-events">No security events recorded yet. Your sign-ins and account changes will appear here.</div>'; $('#all-events').innerHTML = events.length ? events.map(eventMarkup).join('') : '<div class="empty-events">No security activity recorded yet.</div>';
  $('#session-list').innerHTML = data.sessions.length ? data.sessions.map(s => `<div class="session-row"><div class="session-device"><div class="device-icon">▣</div><div><b>${esc(s.device)}</b><span>Started ${esc(prettyTime(s.created_at))}</span></div></div><span>${esc(s.ip)}</span><span>${esc(prettyTime(s.last_seen))}</span><span class="session-current"><i></i>${s.current ? 'CURRENT' : 'ACTIVE'}</span><button class="revoke-button" data-revoke="${Number(s.id)}" ${s.current ? 'disabled title="Sign out to end this session"' : ''}>Revoke</button></div>`).join('') : '<div class="session-empty">No active sessions.</div>';
  $('#intel-alerts').textContent = data.failed_signins_7d; $('#intel-copy').textContent = data.failed_signins_7d ? `${data.failed_signins_7d} failed sign-in ${data.failed_signins_7d === 1 ? 'attempt' : 'attempts'} recorded in the past week.` : 'No unusual sign-in patterns found in the past week.';
  if (!$('#twofa-controls')) {
    const row = document.createElement('div'); row.id = 'twofa-controls'; row.className = 'intel-line';
    const label = document.createElement('span'); label.textContent = 'TWO FACTOR AUTH';
    const status = document.createElement('b'); status.id = 'twofa-state';
    const action = document.createElement('button'); action.id = 'twofa-action'; action.className = 'inline-link';
    row.append(label, status, action); $('.intelligence-panel').append(row);
  }
  $('#twofa-state').textContent = data.totp_enabled ? 'ENABLED' : 'NOT SET'; $('#twofa-state').classList.toggle('good-text', data.totp_enabled); $('#twofa-action').textContent = data.totp_enabled ? 'DISABLE' : 'SET UP';
  $('#dashboard-alert').classList.toggle('hidden', !data.failed_signins_7d); if (data.failed_signins_7d) $('#dashboard-alert').textContent = `Login intelligence recorded ${data.failed_signins_7d} failed sign-in ${data.failed_signins_7d === 1 ? 'attempt' : 'attempts'} in the last 7 days. Review your activity if these were not yours.`;
}
async function loadDashboard() { try { const data = await api('/api/dashboard'); renderDashboard(data); } catch (error) { if (error.message.includes('Sign in') || error.message.includes('Session')) signOutLocal(); else toast(error.message, true); } }
function signOutLocal() { state.user = null; document.body.classList.remove('logged-in'); $('#dashboard-view').classList.add('hidden'); $('#auth-view').classList.remove('hidden'); showMode('login'); }
function toast(message, isError = false) { const node = document.createElement('div'); node.className = `toast${isError ? ' error' : ''}`; node.textContent = message; document.body.append(node); setTimeout(() => node.remove(), 3600); }
function modalShell(title, copy, content) { closeModal(); const root = $('#modal-root'); root.innerHTML = `<div class="modal-backdrop"><section class="modal" role="dialog" aria-modal="true"><div class="modal-head"><h2>${esc(title)}</h2><button type="button" class="modal-close" aria-label="Close">×</button></div><p>${esc(copy)}</p>${content}</section></div>`; $('.modal-close').addEventListener('click', closeModal); $('.modal-backdrop').addEventListener('click', e => { if (e.target.classList.contains('modal-backdrop')) closeModal(); }); }
function closeModal() { $('#modal-root').innerHTML = ''; }
function openForgot() {
  modalShell('Reset your password', 'Enter your account email and we will send a single use reset link if the account exists.', '<form id="forgot-form" class="form-stack"><label>Email address<div class="input-wrap"><input type="email" name="email" autocomplete="email" placeholder="you@company.com" required></div></label><button class="primary-button" type="submit">Send reset link</button><div class="modal-feedback"></div></form>');
  $('#forgot-form').addEventListener('submit', async e => { e.preventDefault(); const email = new FormData(e.currentTarget).get('email'); try { const result = await api('/api/forgot-password', {method:'POST', body:JSON.stringify({email})}); $('.modal-feedback').textContent = result.message; $('.modal-feedback').classList.add('ok'); } catch (err) { $('.modal-feedback').textContent = err.message; } });
}
async function openTotpSetup() {
  try {
    const result = await api('/api/2fa/setup', {method:'POST', body:'{}'});
    modalShell('Set up two factor authentication', 'Add this key to an authenticator app such as 1Password, Google Authenticator, or Microsoft Authenticator, then confirm its current code.', `<div class="secret-box">${esc(result.secret)}</div><p class="passwordless">Account label: <code>${esc(state.user.email)}</code></p><form id="totp-enable" class="form-stack"><label>6 digit authenticator code<div class="input-wrap"><input name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="6" placeholder="000000" required></div></label><button class="primary-button" type="submit">Confirm and enable</button><div class="modal-feedback"></div></form>`);
    $('#totp-enable').addEventListener('submit', async e => { e.preventDefault(); const code = new FormData(e.currentTarget).get('code'); try { const result = await api('/api/2fa/enable', {method:'POST', body:JSON.stringify({code})}); closeModal(); toast(result.message); await loadDashboard(); } catch (err) { $('.modal-feedback').textContent = err.message; } });
  } catch (error) { toast(error.message, true); }
}
function openTotpDisable() {
  modalShell('Disable two factor authentication', 'Confirm with a current authenticator code. Your sign-in will then use only your password.', '<form id="totp-disable" class="form-stack"><label>6 digit authenticator code<div class="input-wrap"><input name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="6" placeholder="000000" required></div></label><button class="primary-button" type="submit">Disable two factor</button><div class="modal-feedback"></div></form>');
  $('#totp-disable').addEventListener('submit', async e => { e.preventDefault(); const code = new FormData(e.currentTarget).get('code'); try { const result = await api('/api/2fa/disable', {method:'POST', body:JSON.stringify({code})}); closeModal(); toast(result.message); await loadDashboard(); } catch (err) { $('.modal-feedback').textContent = err.message; } });
}
async function loadAdmin() {
  try { const data = await api('/api/admin/overview'); state.admin = data; $('#admin-metrics').innerHTML = [['REGISTERED USERS',data.users],['VERIFIED ACCOUNTS',data.verified_users],['ACTIVE SESSIONS',data.sessions],['FAILED SIGN-INS · 24H',data.failed_signins_24h]].map(([label,value]) => `<article class="admin-stat"><span>${label}</span><b>${Number(value)}</b></article>`).join(''); $('#admin-events').innerHTML = data.events.length ? data.events.map(item => eventMarkup({...item, detail:item.email})).join('') : '<div class="empty-events">No platform events recorded yet.</div>'; }
  catch (error) { toast(error.message, true); navigate('overview'); }
}
function navigate(page) {
  $$('.dash-page').forEach(view => view.classList.add('hidden')); const node = $(`#${page}-page`); if (node) node.classList.remove('hidden'); $$('.nav-item').forEach(item => item.classList.toggle('active', item.dataset.nav === page)); $('.breadcrumb b').textContent = page.toUpperCase(); if (page === 'admin') loadAdmin(); if (page === 'sessions' || page === 'activity') loadDashboard();
}
async function processLink() {
  const params = new URLSearchParams(location.hash.slice(1)); const verify = params.get('verify'), reset = params.get('reset');
  if (!verify && !reset) return '';
  history.replaceState({}, '', '/');
  let notice = '';
  if (verify) { try { const result = await api('/api/verify-email', {method:'POST', body:JSON.stringify({token:verify})}); notice = result.message; } catch (error) { notice = error.message; } }
  if (reset) {
    modalShell('Choose a new password', 'Use a strong password you do not use on other services.', '<form id="reset-form" class="form-stack"><label>New password<div class="input-wrap"><input type="password" name="password" autocomplete="new-password" minlength="12" maxlength="128" placeholder="At least 12 characters" required></div></label><button class="primary-button" type="submit">Update password</button><div class="modal-feedback"></div></form>');
    $('#reset-form').addEventListener('submit', async e => { e.preventDefault(); const password = new FormData(e.currentTarget).get('password'); try { const result = await api('/api/reset-password', {method:'POST', body:JSON.stringify({token:reset,password})}); closeModal(); signOutLocal(); feedback(result.message); } catch (error) { $('.modal-feedback').textContent = error.message; } });
  }
  return notice;
}

document.addEventListener('click', async e => {
  const tab = e.target.closest('[data-mode]'); if (tab) showMode(tab.dataset.mode);
  const nav = e.target.closest('[data-nav]'); if (nav && state.user) navigate(nav.dataset.nav);
  const action = e.target.closest('[data-action]')?.dataset.action;
  if (action === 'forgot') openForgot();
  if (action === 'back-login') { document.cookie = 'authnexus_challenge=; Max-Age=0; path=/; SameSite=Strict'; showMode('login'); }
  if (action === 'privacy' || action === 'terms') { e.preventDefault(); toast(`${action === 'privacy' ? 'Privacy' : 'Terms'} information is available in the project README.`); }
  if (e.target.closest('[data-recommend="totp"]')) openTotpSetup();
  if (e.target.closest('#twofa-action')) { if (state.dashboard?.totp_enabled) openTotpDisable(); else openTotpSetup(); }
  if (e.target.closest('[data-recommend="verify"]')) { try { const result = await api('/api/resend-verification', {method:'POST',body:JSON.stringify({email:state.user.email})}); toast(result.message); } catch (error) { toast(error.message,true); } }
  if (e.target.closest('[data-recommend="sessions"]')) navigate('sessions');
  const revoke = e.target.closest('[data-revoke]'); if (revoke) { if (!confirm('Revoke this device session?')) return; try { await api(`/api/sessions/${revoke.dataset.revoke}/revoke`,{method:'POST',body:'{}'}); toast('Session revoked'); await loadDashboard(); } catch (error) { toast(error.message,true); } }
});

$('#toggle-password').addEventListener('click', () => { const input = $('#password'), visible = input.type === 'password'; input.type = visible ? 'text' : 'password'; $('#toggle-password').textContent = visible ? 'HIDE' : 'SHOW'; });
$('#password').addEventListener('input', () => { if (state.mode === 'register') localStrength($('#password').value); });
$('#auth-form').addEventListener('submit', async e => {
  e.preventDefault(); const button = $('#submit-auth'), email = $('#email').value.trim(), password = $('#password').value; button.disabled = true; feedback('');
  try {
    if (state.mode === 'register') { const result = await api('/api/register',{method:'POST',body:JSON.stringify({email,password})}); state.pendingEmail = email; showMode('login'); feedback(result.message); if (!result.email_delivery) $('#resend-verification').classList.remove('hidden'); }
    else { const result = await api('/api/login',{method:'POST',body:JSON.stringify({email,password,remember:$('#remember').checked})}); if (result.requires_2fa) { showMode('twofa'); $('#login-code').focus(); } else showDashboard(result.user); }
  } catch (error) { feedback(error.message,true); } finally { button.disabled = false; }
});
$('#twofa-form').addEventListener('submit', async e => { e.preventDefault(); try { const result = await api('/api/login/2fa',{method:'POST',body:JSON.stringify({code:$('#login-code').value,remember:$('#remember').checked})}); showDashboard(result.user); } catch (error) { feedback(error.message,true); } });
$('#logout-button').addEventListener('click', async () => { try { await api('/api/logout',{method:'POST',body:'{}'}); } catch {} signOutLocal(); });
$('#refresh-admin').addEventListener('click',loadAdmin);
$('.notification').addEventListener('click', () => navigate('activity'));
$('#resend-verification').addEventListener('click', async () => { try { const result = await api('/api/resend-verification',{method:'POST',body:JSON.stringify({email:state.pendingEmail || $('#email').value.trim()})}); feedback(result.message); } catch (error) { feedback(error.message,true); } });

(async function init() {
  try { await api('/api/csrf'); } catch {}
  const linkNotice = await processLink();
  try { const user = await api('/api/me'); showDashboard(user); }
  catch { showMode('login'); if (linkNotice) feedback(linkNotice); }
})();
setInterval(() => {
  if (!state.user || document.hidden) return;
  loadDashboard();
  if ($('#admin-page') && !$('#admin-page').classList.contains('hidden') && state.user.role === 'admin') loadAdmin();
}, 30000);
