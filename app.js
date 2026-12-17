'use strict';
{
const XON = 'https://api.xposedornot.com/v1';
const KEY = 'bw.v1';
const DAY = 864e5;
const $ = s => document.querySelector(s);
const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const uid = () => Math.random().toString(36).slice(2, 10);
const fmtDate = t => t ? new Date(t).toLocaleDateString('en-IN', {day:'numeric', month:'short', year:'numeric'}) : '';
const today = () => new Date().toLocaleDateString('en-IN', {day:'numeric', month:'long', year:'numeric'});
const sleep = ms => new Promise(r => setTimeout(r, ms));

/* ---------- state ---------- */
const blank = () => ({emails: [], breaches: {}, requests: [], aliases: [], contacts: {}, settings: {name:'', city:'', phone:'', autoSend:false, consentAt:null, clientId:'', engine:'google'}});
let S;
try { S = Object.assign(blank(), JSON.parse(localStorage.getItem(KEY)) || {}); S.settings = Object.assign(blank().settings, S.settings); }
catch { S = blank(); }
const save = () => { try { localStorage.setItem(KEY, JSON.stringify(S)); } catch {} };

function toast(msg) { const t = $('#toast'); t.textContent = msg; t.classList.add('show'); clearTimeout(toast.t); toast.t = setTimeout(() => t.classList.remove('show'), 3200); }

/* ---------- breach lookup ---------- */
async function lookup(addr) {
  const r = await fetch(`${XON}/breach-analytics?email=${encodeURIComponent(addr)}`, {headers: {Accept: 'application/json'}});
  if (r.status === 404) return [];
  if (r.status === 429) throw new Error('Too many checks. Wait a minute and try again.');
  if (!r.ok) throw new Error('Lookup service answered ' + r.status);
  const j = await r.json();
  const list = j?.ExposedBreaches?.breaches_details || [];
  return list.map(b => ({
    name: String(b.breach || 'Unknown'),
    domain: String(b.domain || '').toLowerCase(),
    date: String(b.xposed_date || ''),
    records: Number(b.xposed_records) || 0,
    data: String(b.xposed_data || '').split(';').map(s => s.trim()).filter(Boolean),
    details: String(b.details || ''),
    industry: String(b.industry || ''),
    verified: /yes/i.test(String(b.verified || '')),
    risk: String(b.password_risk || ''),
    source: 'XposedOrNot'
  }));
}

async function scanEmail(e, opts = {}) {
  e.scanning = true; renderEmails();
  try {
    const found = await lookup(e.addr);
    const before = new Set(e.breaches);
    const fresh = [];
    for (const b of found) {
      S.breaches[b.name] = Object.assign(S.breaches[b.name] || {}, b);
      if (!before.has(b.name)) { e.breaches.push(b.name); if (e.lastScan) fresh.push(b.name); }
    }
    e.lastScan = Date.now(); e.error = null;
    if (fresh.length) {
      e.newOnes = [...new Set([...(e.newOnes || []), ...fresh])];
      toast(`${fresh.length} new breach${fresh.length > 1 ? 'es' : ''} found for ${e.addr}`);
      await handleNewDetections(e, fresh);
    } else if (!opts.quiet) toast(found.length ? `${e.addr}: found in ${found.length} breach${found.length > 1 ? 'es' : ''}` : `${e.addr}: no known breaches`);
  } catch (err) {
    e.error = (err instanceof TypeError) ? 'Could not reach the breach database (offline or blocked). You can still add breaches by hand.' : err.message;
  }
  e.scanning = false; save(); renderAll();
}

/* ---------- risk ---------- */
const SEVERE = /password|credit|bank|financial|aadhaar|pan|passport|security q|government|health|biometric/i;
const MEDIUM = /phone|address|date of birth|dob|ip address|geographic|employer|name/i;
function severity(b) {
  const d = (b.data || []).join(';');
  if (SEVERE.test(d)) return {lvl: 'High', cls: 'bad'};
  if (MEDIUM.test(d)) return {lvl: 'Medium', cls: 'warn'};
  return {lvl: 'Low', cls: 'ok'};
}
const yearOf = b => (String(b.date).match(/\d{4}/) || [''])[0];
const STEALER = /stealer|txtbase|infostealer|\blogs?\b.*(alien|telegram)|alien.*logs?/i;
const AGG = /stealer|txtbase|combo|collection\s*#|compil|scrap|anti.?public|exploit\.?in|naz\.?api|synthient|telegram|paste|dump|leak.?(list|database)|cit0day/i;
const isAggregate = b => !b.manual && (!b.domain || AGG.test(b.name + ' ' + (b.details || '')));
function company(b) {
  if (b.company) return b.company;
  if (b.manual || !b.domain) return b.name;
  const n = b.name.replace(/[\s_-]*\(?(19|20)\d{2}\)?\s*$/, '').trim();
  const label = b.domain.replace(/^www\./, '').split('.')[0];
  if (n && n.replace(/\W/g, '').toLowerCase().startsWith(label.replace(/\W/g, '').toLowerCase().slice(0, 4))) return n;
  return label ? label[0].toUpperCase() + label.slice(1) : b.name;
}
const ENGINES = {google: ['Google', 'https://www.google.com/search?q='], duckduckgo: ['DuckDuckGo', 'https://duckduckgo.com/?q='], bing: ['Bing', 'https://www.bing.com/search?q='], brave: ['Brave Search', 'https://search.brave.com/search?q='], ecosia: ['Ecosia', 'https://www.ecosia.org/search?q=']};
const searchUrl = q => (ENGINES[S.settings.engine] || ENGINES.google)[1] + encodeURIComponent(q);
const QUERIES = [['Privacy email', c => `${c} privacy email`], ['Grievance officer email', c => `${c} grievance officer email`]];

/* ---------- letters (India) ---------- */
function me() { const s = S.settings; return {name: s.name || '[Your full name]', city: s.city, phone: s.phone}; }
function signOff(email) { const m = me(); return `\n\nYours faithfully,\n${m.name}\nEmail: ${email}${m.phone ? '\nPhone: ' + m.phone : ''}${m.city ? '\n' + m.city : ''}`; }
function compName(b) { return company(b) + (b.domain ? ` (${b.domain})` : ''); }

const TEMPLATES = {
  deletion: {
    label: 'Data deletion request',
    subject: (b, email) => `Request for erasure of personal data and breach information – ${email}`,
    body: (b, email) => `To,
The Grievance Officer / Data Protection Officer
${compName(b)}

Date: ${today()}

Subject: Request for information about a data breach and erasure of my personal data

Dear Sir/Madam,

I am a user (or former user) of your service, registered with the email address ${email}. This address appears in a data breach attributed to ${b.name}${yearOf(b) ? ' in ' + yearOf(b) : ''}${b.data?.length ? ', which exposed: ' + b.data.join(', ') : ''}.

Under Section 43A of the Information Technology Act, 2000 and Rules 5 and 8 of the IT (Reasonable Security Practices and Procedures and Sensitive Personal Data or Information) Rules, 2011, and consistent with my rights under Sections 11, 12 and 13 of the Digital Personal Data Protection Act, 2023, I request that you:

1. Confirm whether you hold any personal data linked to ${email}, and list the categories of data held.
2. Confirm whether my data was part of the above incident. Tell me when it happened, which data was affected, how it happened, and what you have done since.
3. Tell me whether my data has been shared with, or sold to, any third party, and name them.
4. Permanently erase all personal data relating to me, including backups, unless a specific law requires you to keep it. If so, tell me which law and for how long.
5. Instruct any processors or third parties you shared my data with to erase it as well.
6. Confirm in writing when all of the above is complete.

Under Rule 5(9) of the SPDI Rules, please resolve this grievance within one month of receipt. If I do not receive a satisfactory reply, I will escalate the matter to the appropriate authorities, including CERT-In, the Adjudicating Officer under Section 46 of the IT Act and the Data Protection Board of India.

Please treat this request as confidential. Do not use the email address above for marketing.${signOff(email)}`
  },
  escalate: {
    label: 'Reminder / escalation',
    subject: (b, email) => `Second notice: unresolved data erasure grievance – ${email}`,
    body: (b, email, req) => `To,
The Grievance Officer
${compName(b)}

Date: ${today()}

Subject: Second notice – grievance unresolved beyond the one-month period

Dear Sir/Madam,

On ${req?.sentAt ? fmtDate(req.sentAt) : '[date]'} I sent you a grievance asking for information about the data breach involving my email address ${email} and for erasure of my personal data. I have not received a satisfactory reply within the one month required by Rule 5(9) of the IT (SPDI) Rules, 2011.

Please complete the erasure and send me written confirmation within 7 days. If you do not, I will:
• report the incident to CERT-In;
• file a claim for compensation under Section 43A before the Adjudicating Officer under Section 46 of the IT Act, 2000; and
• file a complaint with the Data Protection Board of India under the Digital Personal Data Protection Act, 2023.

This letter may be used as evidence of my attempt to resolve the matter with you first.${signOff(email)}`
  },
  access: {
    label: 'Ask what data they hold',
    subject: (b, email) => `Request for a summary of my personal data – ${email}`,
    body: (b, email) => `To,
The Grievance Officer / Data Protection Officer
${compName(b)}

Date: ${today()}

Subject: Request for a summary of the personal data you hold about me

Dear Sir/Madam,

I hold, or held, an account with you under the email address ${email}. Under Section 11 of the Digital Personal Data Protection Act, 2023, and Rule 5 of the IT (SPDI) Rules, 2011, please send me:

1. A copy or summary of all personal data you hold that is linked to ${email} or to my name and phone number. This includes profile details, contact details, order and payment history, location data, device and IP logs, messages, and any inferences or profiles you have built.
2. The purposes for which you process each category of data.
3. The names of every company or person you have shared my data with, or sold it to, and what was shared.
4. How long you keep each category of data.
5. Whether any of my data was involved in a security incident, and if so, the details.

Please reply within one month, as Rule 5(9) of the SPDI Rules requires.${signOff(email)}`
  },
  certin: {
    label: 'Report to CERT-In',
    subject: (b, email) => `Data breach report – ${b.name}${yearOf(b) ? ' (' + yearOf(b) + ')' : ''}`,
    to: 'incident@cert-in.org.in',
    body: (b, email) => `To,
The Indian Computer Emergency Response Team (CERT-In)
Ministry of Electronics and Information Technology

Date: ${today()}

Subject: Report of a personal data breach affecting an Indian user

Dear Sir/Madam,

I am reporting a data breach that exposed my personal data.

Organisation: ${compName(b)}
Approximate date of breach: ${b.date || 'unknown'}
Data exposed: ${b.data?.length ? b.data.join(', ') : 'unknown'}
${b.records ? 'Records reportedly exposed: ' + b.records.toLocaleString('en-IN') + '\n' : ''}Affected email address: ${email}
How I found out: the breach is listed in public breach-notification databases (${b.source || 'XposedOrNot / Have I Been Pwned'}).

I request CERT-In to check whether this incident was reported under the CERT-In Directions of 28 April 2022, which require reporting within 6 hours. I also request any action it considers appropriate to protect affected users.${signOff(email)}`
  },
  optout: {
    label: 'Stop using my data / opt-out',
    subject: (b, email) => `Withdrawal of consent and erasure request – ${email}`,
    body: (b, email) => `To,
The Grievance Officer
${compName(b)}

Date: ${today()}

Dear Sir/Madam,

I am receiving unsolicited messages at ${email}, and I believe you obtained or used this address. I never knowingly gave you consent to process my data, or I now withdraw any consent I gave.

Under Rule 5 of the IT (SPDI) Rules, 2011, and Sections 6(4), 12 and 13 of the Digital Personal Data Protection Act, 2023, please:
1. Tell me where you obtained my email address (the source or vendor).
2. Stop all processing of my data and remove me from every list.
3. Erase my data and tell any party you shared it with to do the same.
4. Confirm in writing within one month.${signOff(email)}`
  }
};

function draftRequest(type, breachName, email, extra = {}) {
  const b = S.breaches[breachName] || {name: breachName, domain: ''};
  const t = TEMPLATES[type];
  const prev = extra.prev;
  const req = {
    id: uid(), type, breach: breachName, email, created: Date.now(), status: 'draft',
    to: t.to || S.contacts[b.domain] || '',
    subject: t.subject(b, email), body: t.body(b, email, prev), parent: prev?.id || null, ...extra.fields
  };
  delete req.prev;
  S.requests.unshift(req); save();
  return req;
}

/* ---------- sending ---------- */
const gmailLink = r => `https://mail.google.com/mail/?view=cm&fs=1&to=${encodeURIComponent(r.to)}&su=${encodeURIComponent(r.subject)}&body=${encodeURIComponent(r.body)}`;
const mailtoLink = r => `mailto:${encodeURIComponent(r.to)}?subject=${encodeURIComponent(r.subject)}&body=${encodeURIComponent(r.body)}`;

let gTok = null, gExp = 0;
function loadGis() {
  return new Promise((res, rej) => {
    if (window.google?.accounts?.oauth2) return res();
    const s = document.createElement('script');
    s.src = 'https://accounts.google.com/gsi/client'; s.async = true;
    s.onload = () => res(); s.onerror = () => rej(new Error('Could not load Google sign-in.'));
    document.head.append(s);
  });
}
async function gmailToken() {
  if (gTok && Date.now() < gExp) return gTok;
  if (!S.settings.clientId) throw new Error('Gmail is not connected yet. Open Settings → Connect Gmail.');
  await loadGis();
  return new Promise((res, rej) => {
    const c = google.accounts.oauth2.initTokenClient({
      client_id: S.settings.clientId,
      scope: 'https://www.googleapis.com/auth/gmail.send',
      callback: t => { if (t.error) return rej(new Error(t.error_description || t.error)); gTok = t.access_token; gExp = Date.now() + (Number(t.expires_in) - 60) * 1000; res(gTok); },
      error_callback: e => rej(new Error(e?.message || e?.type || 'Google sign-in was cancelled.'))
    });
    c.requestAccessToken();
  });
}
const b64 = s => { const by = new TextEncoder().encode(s); let bin = ''; for (const x of by) bin += String.fromCharCode(x); return btoa(bin); };
async function gmailSend(r) {
  if (!/^[^\s@,;]+@[^\s@,;]+\.[^\s@,;]+$/.test(r.to)) throw new Error('Add a valid recipient address first.');
  const tok = await gmailToken();
  const raw = [`To: ${r.to}`, `Subject: =?UTF-8?B?${b64(r.subject)}?=`, 'MIME-Version: 1.0', 'Content-Type: text/plain; charset=UTF-8', 'Content-Transfer-Encoding: base64', '', b64(r.body).replace(/.{76}/g, '$&\r\n')].join('\r\n');
  const res = await fetch('https://gmail.googleapis.com/gmail/v1/users/me/messages/send', {
    method: 'POST', headers: {Authorization: 'Bearer ' + tok, 'Content-Type': 'application/json'},
    body: JSON.stringify({raw: b64(raw).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')})
  });
  if (res.status === 401) { gTok = null; throw new Error('Google sign-in expired. Try again.'); }
  if (!res.ok) throw new Error('Gmail refused to send (' + res.status + ').');
}
function markSent(r, via) {
  counter('requests', true);
  r.status = 'sent'; r.sentAt = Date.now(); r.via = via; r.dueAt = r.sentAt + 30 * DAY;
  const dom = S.breaches[r.breach]?.domain;
  if (dom && r.to && r.type !== 'certin') S.contacts[dom] = r.to;
  save(); renderAll();
}

/* auto-send on new detections — only with prior consent and a confirmed address */
async function handleNewDetections(e, names) {
  for (const n of names) {
    if (isAggregate(S.breaches[n] || {}) || S.requests.some(r => r.breach === n && r.email === e.addr && r.type === 'deletion')) continue;
    const r = draftRequest('deletion', n, e.addr, {fields: {auto: true}});
    if (S.settings.autoSend && S.settings.consentAt && r.to && S.settings.clientId) {
      try { await gmailSend(r); markSent(r, 'auto (Gmail)'); toast(`Deletion request sent to ${r.to}`); }
      catch (err) { r.queued = true; r.qErr = err.message; save(); }
    }
  }
}

/* ---------- dialogs ---------- */
function openDlg(html, onReady) { const d = $('#dlg'); $('#dlgBody').innerHTML = html; d.showModal(); onReady && onReady($('#dlgBody')); }
function closeDlg() { $('#dlg').close(); }
$('#dlg').addEventListener('click', ev => { if (ev.target === $('#dlg')) closeDlg(); });

function consentDialog(r) {
  return new Promise(res => {
    openDlg(`<h2>Send this email for you?</h2>
      <p>BreachWatch will send this email <b>from your Gmail account</b>:</p>
      <dl class="kv"><dt>To</dt><dd>${esc(r.to)}</dd><dt>Subject</dt><dd>${esc(r.subject)}</dd></dl>
      <p class="muted">Sending is off unless you allow it. Choosing "every time" means future deletion requests are sent automatically when a new breach is found, but only to company addresses you've already confirmed. You can turn this off in Settings.</p>
      <div class="btns">
        <button type="button" class="btn" data-c="once">Send this one only</button>
        <button type="button" class="btn ghost" data-c="always">Send, and allow for future breaches</button>
        <button type="button" class="btn ghost" data-c="no">Cancel</button>
      </div>`, body => body.querySelectorAll('[data-c]').forEach(b => b.onclick = () => { closeDlg(); res(b.dataset.c); }));
  });
}

function composer(r) {
  const b = S.breaches[r.breach] || {};
  const guesses = b.domain ? ['privacy', 'grievance', 'dpo', 'support'].map(p => `${p}@${b.domain}`) : [];
  const eng = (ENGINES[S.settings.engine] || ENGINES.google)[0];
  openDlg(`<h2>${esc(TEMPLATES[r.type].label)}</h2>
    <p class="muted">Breach: ${esc(b.name || r.breach)} · for ${esc(r.email)}</p>
    ${r.type !== 'certin' ? `<label>Company or platform<input id="cCo" type="text" value="${esc(company(b))}"></label>
    <div class="btns">${QUERIES.map(([l], i) => `<a class="btn ghost sm" data-q="${i}" target="_blank" rel="noopener" style="display:inline-flex;align-items:center;text-decoration:none">Search: ${l}</a>`).join('')}</div>
    <p class="muted">Each button searches ${esc(eng)} separately, for example "<span id="cQ"></span>". You can change the search engine in Settings.</p>` : ''}
    <label>To<input id="cTo" type="email" value="${esc(r.to)}" placeholder="grievance officer's email"></label>
    ${r.type !== 'certin' && guesses.length ? `<div class="hint">${guesses.map(g => `<button type="button" class="chip" data-g="${esc(g)}">${esc(g)}</button>`).join('')}</div>
    <p class="muted">These are common addresses, not confirmed ones. Use the address from the company's privacy policy if you can find it.</p>` : ''}
    <label>Subject<input id="cSub" type="text" value="${esc(r.subject)}"></label>
    <label>Message<textarea id="cBody" rows="12">${esc(r.body)}</textarea></label>
    <div class="btns">
      <button type="button" class="btn pink" id="cSend">Send for me</button>
      <a class="btn ghost" id="cGmail" target="_blank" rel="noopener" style="display:inline-flex;align-items:center;text-decoration:none">Open in Gmail</a>
      <a class="btn ghost" id="cMail" style="display:inline-flex;align-items:center;text-decoration:none">Mail app</a>
      <button type="button" class="btn ghost" id="cCopy">Copy</button>
    </div>
    <div class="btns"><button type="button" class="btn ghost sm" id="cMark">I sent it myself</button><button type="button" class="btn ghost sm" id="cSave">Save draft</button><button type="button" class="btn ghost sm" id="cDel">Delete</button></div>`,
  body => {
    const co = body.querySelector('#cCo');
    const syncCo = () => { if (!co) return; const c = co.value.trim() || b.name; body.querySelector('#cQ').textContent = QUERIES[0][1](c); body.querySelectorAll('[data-q]').forEach(a => a.href = searchUrl(QUERIES[+a.dataset.q][1](c))); };
    if (co) { syncCo(); co.addEventListener('change', () => {
      const c = co.value.trim(); const bb = S.breaches[r.breach]; if (!bb || !c || c === company(bb)) return;
      const old = compName(bb); bb.company = c; r.body = r.body.split(old).join(compName(bb)); body.querySelector('#cBody').value = r.body; save(); renderAll();
    }); co.addEventListener('input', syncCo); }
    const sync = () => { r.to = body.querySelector('#cTo').value.trim(); r.subject = body.querySelector('#cSub').value; r.body = body.querySelector('#cBody').value; body.querySelector('#cGmail').href = gmailLink(r); body.querySelector('#cMail').href = mailtoLink(r); save(); };
    sync(); body.addEventListener('input', sync);
    body.querySelectorAll('[data-g]').forEach(c => c.onclick = () => { body.querySelector('#cTo').value = c.dataset.g; sync(); });
    body.querySelector('#cCopy').onclick = async () => { try { await navigator.clipboard.writeText(`To: ${r.to}\nSubject: ${r.subject}\n\n${r.body}`); toast('Copied'); } catch { toast('Copy blocked – select the text manually'); } };
    body.querySelector('#cGmail').addEventListener('click', () => { r.opened = Date.now(); save(); setTimeout(() => toast('Sent it from Gmail? Tap "I sent it myself" to start the 30-day clock.'), 600); });
    body.querySelector('#cMark').onclick = () => { if (!r.to) return toast('Add the recipient first'); markSent(r, 'self'); closeDlg(); toast('Marked as sent. Reply is due in 30 days.'); };
    body.querySelector('#cSave').onclick = () => { closeDlg(); renderAll(); toast('Draft saved'); };
    body.querySelector('#cDel').onclick = () => { S.requests = S.requests.filter(x => x !== r); save(); closeDlg(); renderAll(); };
    body.querySelector('#cSend').onclick = async () => {
      if (!r.to) return toast('Add the recipient first');
      let ok = S.settings.autoSend && S.settings.consentAt;
      if (!ok) {
        closeDlg();
        const c = await consentDialog(r);
        if (c === 'no') return composer(r);
        if (c === 'always') { S.settings.autoSend = true; S.settings.consentAt = Date.now(); save(); renderSettings(); }
      }
      try { await gmailSend(r); markSent(r, 'Gmail (app)'); if ($('#dlg').open) closeDlg(); toast('Sent from your Gmail ✓'); }
      catch (err) { toast(err.message); if (!S.settings.clientId) { location.hash = '#settings'; $('.setup').open = true; } }
    };
  });
}

function addManual(email) {
  openDlg(`<h2>Add a breach by hand</h2>
    <p class="muted">Found something on <a href="https://haveibeenpwned.com" target="_blank" rel="noopener">Have I Been Pwned</a> or in a company notice? Add it here so you can track it and send requests.</p>
    <label>Company / breach name<input id="mName" required placeholder="e.g. Domino's India"></label>
    <div class="grid2"><label>Website<input id="mDom" placeholder="dominos.co.in"></label><label>Date<input id="mDate" placeholder="2021 or May 2021"></label></div>
    <label>What leaked (comma-separated)<input id="mData" placeholder="Email addresses, Phone numbers, Names"></label>
    <div class="btns"><button type="button" class="btn" id="mOk">Add</button><button type="button" class="btn ghost" id="mNo">Cancel</button></div>`,
  body => {
    body.querySelector('#mNo').onclick = closeDlg;
    body.querySelector('#mOk').onclick = () => {
      const name = body.querySelector('#mName').value.trim(); if (!name) return toast('Enter a name');
      S.breaches[name] = Object.assign(S.breaches[name] || {}, {name, domain: body.querySelector('#mDom').value.trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, ''), date: body.querySelector('#mDate').value.trim(), data: body.querySelector('#mData').value.split(',').map(s => s.trim()).filter(Boolean), source: 'Added by you', manual: true});
      const e = S.emails.find(x => x.addr === email); if (e && !e.breaches.includes(name)) e.breaches.push(name);
      save(); closeDlg(); renderAll();
    };
  });
}

/* ---------- render: breaches ---------- */
function sourceTrace(b, email) {
  const lines = [];
  if (STEALER.test(b.name + ' ' + (b.details || ''))) return `<div><b>Origin: malware on a device, not a company.</b> "Stealer logs" are data taken by malware (an infostealer) running on a computer or phone you used. The malware copies passwords saved in the browser, cookies and autofill data, and the logs are then sold or shared on Telegram. No company was hacked, so there's no company to send a deletion request to.</div>
    <div><b>What to do:</b> scan your devices with antivirus software. Change every password that was saved in your browser, starting with email, banking and UPI apps. Sign out of all sessions (Google: Security → Your devices). Turn on 2-step verification. To see <i>which websites</i> were captured with your email, verify your address on Have I Been Pwned. Its free dashboard lists them.</div>`;
  if (isAggregate(b)) return `<div><b>Origin: a compiled list, not one company.</b> "${esc(b.name)}" combines data from many older breaches and scrapes. You can't trace it to one source from this alone. Look at the other breaches listed for this address: the true source is usually among them.</div><div><b>What to do:</b> change any password you reused, and turn on 2-step verification.</div>`;
  if (b.domain) lines.push(`<b>Origin:</b> ${esc(b.name)}'s systems (${esc(b.domain)}). Your address was in data taken from them.`);
  else lines.push(`<b>Origin:</b> ${esc(b.name)}. This may be a compiled list collected from many sources rather than one company.`);
  if (/combo|collection|compil|scrap|list|dump/i.test(b.name + ' ' + b.details)) lines.push('This looks like a compiled list or scrape, so it probably mixes data from older breaches.');
  const al = S.aliases.find(a => a.alias.toLowerCase() === email.toLowerCase());
  if (al) lines.push(`This address is your tagged address for <b>${esc(al.site)}</b>. ${esc(al.site)} is the likely source.`);
  return lines.map(l => `<div>${l}</div>`).join('');
}

function renderEmails() {
  const box = $('#emails');
  if (!S.emails.length) { box.innerHTML = `<div class="card empty">No addresses yet. Add one above to start.</div>`; return; }
  box.innerHTML = S.emails.map((e, i) => {
    const list = e.breaches.map(n => S.breaches[n] || {name: n}).sort((a, b) => (yearOf(b) || 0) - (yearOf(a) || 0));
    return `<article class="email">
      <div class="ehead"><div><b>${esc(e.addr)}</b><div class="muted">${e.scanning ? 'Checking…' : e.lastScan ? `${list.length} breach${list.length === 1 ? '' : 'es'} · checked ${fmtDate(e.lastScan)}` : 'Not checked yet'}</div>
        ${e.error ? `<div class="muted" style="color:var(--pink)">${esc(e.error)}</div>` : ''}</div>
        <div class="btns"><button class="btn sm" data-scan="${i}" ${e.scanning ? 'disabled' : ''}>Re-scan</button><button class="btn ghost sm" data-man="${i}">Add by hand</button><a class="btn ghost sm" style="display:inline-flex;align-items:center;text-decoration:none" target="_blank" rel="noopener" href="https://haveibeenpwned.com/">Check on HIBP</a><button class="btn ghost sm" data-rm="${i}" aria-label="Remove ${esc(e.addr)}">Remove</button></div></div>
      ${list.length ? list.map(b => {
        const sv = severity(b), reqs = S.requests.filter(r => r.breach === b.name && r.email === e.addr);
        const del = reqs.find(r => r.type === 'deletion');
        const isNew = (e.newOnes || []).includes(b.name);
        return `<div class="breach"><div class="yr">${esc(yearOf(b) || '—')}</div><div>
          <div class="bt"><b>${esc(b.name)}</b>${isAggregate(b) ? '<span class="tag warn">Compiled / stealer logs</span>' : ''}${b.domain ? `<span class="muted">${esc(b.domain)}</span>` : ''}${isNew ? '<span class="tag bad">New</span>' : ''}<span class="tag ${sv.cls}">${sv.lvl} risk</span>${b.verified ? '<span class="tag">Verified</span>' : ''}${b.records ? `<span class="muted">${b.records.toLocaleString('en-IN')} accounts</span>` : ''}</div>
          ${b.data?.length ? `<div class="tags">${b.data.map(d => `<span class="tag${SEVERE.test(d) ? ' bad' : ''}">${esc(d)}</span>`).join('')}</div>` : ''}
          ${b.details ? `<div class="desc">${esc(b.details.length > 320 ? b.details.slice(0, 320) + '…' : b.details)}</div>` : ''}
          <div class="src">${sourceTrace(b, e.addr)}</div>
          <div class="btns">
            ${isAggregate(b) ? '' : del ? `<button class="btn ghost sm" data-open="${del.id}">Deletion request: ${del.status === 'sent' ? 'sent ' + fmtDate(del.sentAt) : del.status === 'closed' ? 'resolved' : 'draft'}</button>` : `<button class="btn pink sm" data-req="deletion" data-b="${esc(b.name)}" data-e="${esc(e.addr)}">Request deletion</button>`}
            ${isAggregate(b) ? '' : `<button class="btn ghost sm" data-req="access" data-b="${esc(b.name)}" data-e="${esc(e.addr)}">Ask what they hold</button>
            <button class="btn ghost sm" data-req="certin" data-b="${esc(b.name)}" data-e="${esc(e.addr)}">Report to CERT-In</button>`}
            ${SEVERE.test((b.data || []).join()) ? `<span class="muted" style="align-self:center">Change this password everywhere you reused it.</span>` : ''}
          </div></div></div>`;
      }).join('') : `<div class="empty">${e.lastScan ? 'No known breaches in the free database. Also check HIBP and add anything it finds by hand.' : ''}</div>`}
    </article>`;
  }).join('');
}

function renderSummary() {
  const all = new Set(S.emails.flatMap(e => e.breaches));
  const high = [...all].filter(n => severity(S.breaches[n] || {}).lvl === 'High').length;
  const sent = S.requests.filter(r => r.status === 'sent').length;
  const overdue = S.requests.filter(r => r.status === 'sent' && r.dueAt < Date.now()).length;
  $('#summary').innerHTML = [
    [S.emails.length, 'addresses watched'], [all.size, 'breaches found', all.size ? 'hot' : ''], [high, 'with passwords or financial data', high ? 'hot' : ''], [sent, 'requests awaiting reply'], [overdue, 'overdue (escalate)', overdue ? 'hot' : '']
  ].map(([n, l, c]) => `<div class="stat ${c || ''}"><b>${n}</b><span>${l}</span></div>`).join('');
  const b = $('#dueBadge'); b.hidden = !overdue; b.textContent = overdue;
}

/* ---------- render: requests ---------- */
let reqFilter = 'all';
function renderReqs() {
  const now = Date.now();
  const st = r => r.status === 'sent' && r.dueAt < now ? 'overdue' : r.status;
  const list = S.requests.filter(r => reqFilter === 'all' || st(r) === reqFilter);
  const q = S.requests.filter(r => r.queued && r.status === 'draft');
  $('#queueNote').innerHTML = q.length ? `<div class="card verdict">${q.length} automatic request${q.length > 1 ? 's' : ''} could not be sent (${esc(q[0].qErr)}). <button class="btn sm" id="flushQ">Send now</button></div>` : '';
  $('#reqs').innerHTML = list.length ? list.map(r => {
    const s = st(r);
    const label = {draft: 'Draft', sent: `Sent ${fmtDate(r.sentAt)} · reply due ${fmtDate(r.dueAt)}`, overdue: `Overdue since ${fmtDate(r.dueAt)}`, closed: `Resolved ${fmtDate(r.closedAt)}`}[s];
    return `<div class="card req"><div><b>${esc(TEMPLATES[r.type].label)}</b> · ${esc(r.breach)}<div class="muted">${esc(r.email)}${r.to ? ' → ' + esc(r.to) : ''}${r.via ? ' · via ' + esc(r.via) : ''}</div>
      <span class="tag ${s === 'overdue' ? 'bad' : s === 'closed' ? 'ok' : s === 'sent' ? 'warn' : ''}">${label}</span></div>
      <div class="btns"><button class="btn ghost sm" data-open="${r.id}">${s === 'draft' ? 'Edit & send' : 'View'}</button>
      ${s === 'overdue' ? `<button class="btn pink sm" data-esc="${r.id}">Escalate</button>` : ''}
      ${s === 'sent' || s === 'overdue' ? `<button class="btn ghost sm" data-close="${r.id}">Got a reply</button>` : ''}</div></div>`;
  }).join('') : `<div class="card empty">Nothing here yet. Use "Request deletion" on a breach to start.</div>`;
}

/* ---------- trace tools ---------- */
function renderAliases() {
  $('#aliases').innerHTML = S.aliases.length ? `<table class="stack" style="width:100%;border-collapse:collapse;margin-top:8px"><thead><tr><th align="left">Site</th><th align="left">Tagged address</th><th></th></tr></thead><tbody>${
    S.aliases.map((a, i) => `<tr><td>${esc(a.site)}</td><td><code>${esc(a.alias)}</code></td><td><button class="btn ghost sm" data-cp="${i}">Copy</button> <button class="btn ghost sm" data-arm="${i}">Remove</button></td></tr>`).join('')}</tbody></table>` : '';
}
function makeAlias(base, site) {
  const [u, d] = base.split('@'); const tag = site.toLowerCase().replace(/[^a-z0-9]+/g, '').slice(0, 20) || 'site';
  return `${u.split('+')[0]}+${tag}@${d}`;
}

const ESPS = [[/sendgrid\.net/i, 'SendGrid (Twilio)'], [/amazonses\.com/i, 'Amazon SES'], [/mcsv\.net|mailchimp|mandrillapp/i, 'Mailchimp / Mandrill'], [/mailgun/i, 'Mailgun'], [/sparkpost/i, 'SparkPost'], [/sendinblue|brevo/i, 'Brevo (Sendinblue)'], [/hubspot/i, 'HubSpot'], [/salesforce|exacttarget|mc\.s\d/i, 'Salesforce Marketing Cloud'], [/zoho/i, 'Zoho'], [/netcore|pepipost/i, 'Netcore / Pepipost'], [/moengage/i, 'MoEngage'], [/clevertap/i, 'CleverTap'], [/klaviyo/i, 'Klaviyo'], [/constantcontact/i, 'Constant Contact'], [/outlook\.com|protection\.outlook/i, 'Microsoft 365 / Outlook'], [/google\.com/i, 'Google / Gmail']];
function analyzeHeaders(txt) {
  const unfolded = txt.replace(/\r?\n[ \t]+/g, ' ');
  const head = unfolded.split(/\r?\n\r?\n/)[0];
  const get = n => [...head.matchAll(new RegExp('^' + n + ':\\s*(.*)$', 'gim'))].map(m => m[1].trim());
  const addr = s => ((s || '').match(/[\w.+-]+@[\w-]+(\.[\w-]+)+/) || [''])[0].toLowerCase();
  const dom = s => (addr(s).split('@')[1] || '');
  const from = get('From')[0], ret = get('Return-Path')[0], reply = get('Reply-To')[0], to = get('Delivered-To')[0] || get('To')[0], subj = get('Subject')[0];
  const dkim = get('DKIM-Signature').map(s => (s.match(/\bd=([^;\s]+)/i) || [])[1]).filter(Boolean);
  const auth = get('Authentication-Results').join(' ');
  const recv = get('Received');
  const unsub = get('List-Unsubscribe')[0];
  const ips = [...new Set(recv.flatMap(r => r.match(/\b\d{1,3}(\.\d{1,3}){3}\b/g) || []).filter(ip => !/^(10|127|192\.168|172\.(1[6-9]|2\d|3[01]))\./.test(ip)))];
  const all = head;
  const esps = [...new Set(ESPS.filter(([re]) => re.test(all)).map(([, n]) => n))];
  const toAddr = addr(to), tagMatch = toAddr.match(/^[^+@]+\+([^@]+)@/);
  const alias = S.aliases.find(a => a.alias.toLowerCase() === toAddr);
  const fd = dom(from), domains = [...new Set([fd, dom(ret), dom(reply), ...dkim].filter(Boolean))];
  const mismatch = fd && dkim.length && !dkim.some(d => fd.endsWith(d) || d.endsWith(fd));
  let verdict;
  if (alias) verdict = `<div class="verdict"><b>Source found:</b> this was sent to the tagged address you gave only to <b>${esc(alias.site)}</b> (created ${fmtDate(alias.created)}). ${esc(alias.site)} leaked, sold or shared your address. You can send them an opt-out and erasure request.</div>`;
  else if (tagMatch) verdict = `<div class="verdict"><b>Clue:</b> sent to <code>${esc(toAddr)}</code>. The tag "<b>${esc(tagMatch[1])}</b>" shows which site you gave this address to.</div>`;
  else verdict = `<div class="verdict ok">This was sent to your plain address, so the exact source can't be proven. The organisation paying for the sending service (below) is the best lead. Use tagged addresses from now on.</div>`;
  if (!head.match(/^(from|received|subject):/im)) return `<p class="muted">That doesn't look like email headers. In Gmail open the email, then ⋮ → Show original, and copy everything.</p>`;
  return verdict + `<dl class="kv">
    <dt>Subject</dt><dd>${esc(subj || '—')}</dd>
    <dt>Claims to be from</dt><dd>${esc(from || '—')}</dd>
    <dt>Bounces go to</dt><dd>${esc(ret || '—')}</dd>
    ${reply ? `<dt>Replies go to</dt><dd>${esc(reply)}</dd>` : ''}
    <dt>Signed by (DKIM)</dt><dd>${esc(dkim.join(', ') || 'not signed')}${mismatch ? ' <span class="tag bad">differs from sender</span>' : ''}</dd>
    <dt>Sending service</dt><dd>${esc(esps.join(', ') || 'unknown')}</dd>
    <dt>Authentication</dt><dd>${['spf', 'dkim', 'dmarc'].map(k => { const m = auth.match(new RegExp(k + '=(\\w+)', 'i')); return m ? `${k.toUpperCase()} ${esc(m[1])}` : ''; }).filter(Boolean).join(' · ') || '—'}</dd>
    <dt>Delivered to</dt><dd>${esc(toAddr || '—')}</dd>
    <dt>Server path</dt><dd>${recv.length} hop${recv.length === 1 ? '' : 's'}${ips.length ? ' · public IPs: ' + ips.slice(0, 4).map(esc).join(', ') : ''}</dd>
    ${unsub ? `<dt>Unsubscribe</dt><dd>${esc(unsub.slice(0, 200))}</dd>` : ''}
  </dl>
  <p class="muted"><b>Who to contact:</b> ${domains.length ? domains.map(d => `<code>${esc(d)}</code>`).join(' ') : 'unknown'}. The domain that signs the email (DKIM) is usually the company responsible. If it's a sending service like SendGrid or Amazon SES, report abuse to that service and they will identify their customer.${esps.length ? ' ' : ''}</p>
  ${domains[0] ? `<button class="btn sm" id="hdrReq" data-d="${esc(dkim[0] || fd)}" data-e="${esc(toAddr)}">Draft opt-out to ${esc(dkim[0] || fd)}</button>` : ''}`;
}

async function checkPassword(pw) {
  const buf = await crypto.subtle.digest('SHA-1', new TextEncoder().encode(pw));
  const hex = [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('').toUpperCase();
  const r = await fetch('https://api.pwnedpasswords.com/range/' + hex.slice(0, 5), {headers: {'Add-Padding': 'true'}});
  if (!r.ok) throw new Error('Service answered ' + r.status);
  const line = (await r.text()).split('\n').find(l => l.startsWith(hex.slice(5)));
  return line ? Number(line.split(':')[1]) : 0;
}

/* ---------- settings ---------- */
function renderSettings() {
  const s = S.settings;
  $('#meName').value = s.name; $('#meCity').value = s.city; $('#mePhone').value = s.phone; $('#cidIn').value = s.clientId;
  $('#engine').value = ENGINES[s.engine] ? s.engine : 'google';
  $('#autoSend').checked = !!(s.autoSend && s.consentAt);
  $('#consentInfo').textContent = s.autoSend && s.consentAt ? `Allowed on ${fmtDate(s.consentAt)}.${s.clientId ? '' : ' Gmail is not connected yet, so nothing can be sent.'}` : '';
  $('#originHint').textContent = location.origin;
}

/* ---------- anonymous community counters (no emails or results are sent) ---------- */
const CNT = 'https://abacus.jasoncameron.dev';
const NS = 'devikasrc-breachwatch';
const counts = {};
async function counter(key, hit) {
  try {
    const r = await fetch(`${CNT}/${hit ? 'hit' : 'get'}/${NS}/${key}`);
    if (!r.ok) return;
    const v = Number((await r.json()).value); if (Number.isFinite(v)) { counts[key] = v; renderCounts(); }
  } catch {}
}
function renderCounts() {
  const parts = [['users', 'people use BreachWatch'], ['emails', 'emails checked'], ['requests', 'requests sent']].filter(([k]) => counts[k] != null);
  const el = $('#community'); el.hidden = !parts.length;
  el.innerHTML = parts.map(([k, l]) => `<span><b>${counts[k].toLocaleString('en-IN')}</b> ${l}</span>`).join('');
}
function initCounts() {
  let first = false; try { first = !localStorage.getItem('bw.counted'); if (first) localStorage.setItem('bw.counted', '1'); } catch {}
  counter('users', first); counter('emails'); counter('requests');
}

/* ---------- routing ---------- */
const VIEWS = ['scan', 'trace', 'act', 'settings'];
function route() {
  const v = VIEWS.includes(location.hash.slice(1)) ? location.hash.slice(1) : 'scan';
  VIEWS.forEach(x => $('#v-' + x).hidden = x !== v);
  document.querySelectorAll('#nav a').forEach(a => a.classList.toggle('on', a.getAttribute('href') === '#' + v));
  window.scrollTo(0, 0);
}
function renderAll() { renderSummary(); renderEmails(); renderReqs(); renderAliases(); }

/* ---------- events ---------- */
$('#addForm').addEventListener('submit', ev => {
  ev.preventDefault();
  const addr = $('#emailIn').value.trim().toLowerCase();
  if (!addr) return;
  if (S.emails.some(e => e.addr === addr)) return toast('Already added');
  const e = {addr, breaches: [], lastScan: null, added: Date.now()};
  S.emails.push(e); counter('emails', true); $('#emailIn').value = ''; save(); renderAll(); scanEmail(e);
});
$('#rescanAll').addEventListener('click', async () => {
  for (const e of S.emails) { await scanEmail(e, {quiet: true}); await sleep(1600); }
  toast('All addresses re-checked');
});
document.addEventListener('click', ev => {
  const t = ev.target.closest('button,a'); if (!t) return;
  const d = t.dataset;
  if (d.scan) scanEmail(S.emails[+d.scan]);
  else if (d.man) addManual(S.emails[+d.man].addr);
  else if (d.rm) { const e = S.emails[+d.rm]; openDlg(`<h2>Remove ${esc(e.addr)}?</h2><p>Its breaches are removed from this device. Requests you've drafted or sent are kept.</p><div class="btns"><button type="button" class="btn danger" id="y">Remove</button><button type="button" class="btn ghost" id="n">Cancel</button></div>`, b => { b.querySelector('#n').onclick = closeDlg; b.querySelector('#y').onclick = () => { S.emails.splice(+d.rm, 1); save(); closeDlg(); renderAll(); }; }); }
  else if (d.req) { const r = draftRequest(d.req, d.b, d.e); renderAll(); composer(r); }
  else if (d.open) { const r = S.requests.find(x => x.id === d.open); if (r) composer(r); }
  else if (d.esc) { const p = S.requests.find(x => x.id === d.esc); const r = draftRequest('escalate', p.breach, p.email, {prev: p}); r.to = p.to; p.escalated = r.id; save(); renderAll(); composer(r); }
  else if (d.close) { const r = S.requests.find(x => x.id === d.close); r.status = 'closed'; r.closedAt = Date.now(); save(); renderAll(); toast('Marked as resolved'); }
  else if (d.f) { reqFilter = d.f; document.querySelectorAll('#reqFilter .chip').forEach(c => c.classList.toggle('on', c === t)); renderReqs(); }
  else if (d.cp) { navigator.clipboard.writeText(S.aliases[+d.cp].alias).then(() => toast('Copied'), () => toast('Copy blocked')); }
  else if (d.arm) { S.aliases.splice(+d.arm, 1); save(); renderAliases(); }
  else if (t.id === 'flushQ') (async () => { for (const r of S.requests.filter(r => r.queued && r.status === 'draft')) { try { await gmailSend(r); r.queued = false; markSent(r, 'auto (Gmail)'); } catch (err) { toast(err.message); break; } } renderAll(); })();
  else if (t.id === 'hdrReq') {
    const dom = d.d, name = dom;
    S.breaches[name] = S.breaches[name] || {name, domain: dom, date: '', data: ['Email addresses'], source: 'Spam inspector'};
    const r = draftRequest('optout', name, d.e || (S.emails[0]?.addr || '')); composer(r);
  }
});
$('#aliasForm').addEventListener('submit', ev => {
  ev.preventDefault();
  const base = $('#aliasBase').value.trim().toLowerCase(), site = $('#aliasSite').value.trim();
  if (!base.includes('@')) return;
  const alias = makeAlias(base, site);
  if (!S.aliases.some(a => a.alias === alias)) S.aliases.unshift({alias, site, created: Date.now()});
  $('#aliasSite').value = ''; save(); renderAliases();
  navigator.clipboard?.writeText(alias).then(() => toast(alias + ' copied – use it to sign up'), () => toast(alias));
});
$('#hdrBtn').addEventListener('click', () => { $('#hdrOut').innerHTML = analyzeHeaders($('#hdrIn').value); });
$('#pwForm').addEventListener('submit', async ev => {
  ev.preventDefault(); const pw = $('#pwIn').value; if (!pw) return;
  $('#pwOut').innerHTML = '<p class="muted">Checking…</p>';
  try { const n = await checkPassword(pw); $('#pwOut').innerHTML = n ? `<div class="verdict"><b>Leaked ${n.toLocaleString('en-IN')} times.</b> Stop using this password everywhere and switch to a password manager.</div>` : `<div class="verdict ok">Not found in known leaks. That doesn't guarantee it's strong.</div>`; }
  catch { $('#pwOut').innerHTML = '<p class="muted">Could not reach the password service.</p>'; }
  $('#pwIn').value = '';
});
$('#meForm').addEventListener('submit', ev => { ev.preventDefault(); Object.assign(S.settings, {name: $('#meName').value.trim(), city: $('#meCity').value.trim(), phone: $('#mePhone').value.trim()}); save(); toast('Saved. New letters will use these details.'); });
$('#engine').addEventListener('change', ev => { S.settings.engine = ev.target.value; save(); toast('Search engine saved'); });
$('#cidForm').addEventListener('submit', ev => { ev.preventDefault(); S.settings.clientId = $('#cidIn').value.trim(); gTok = null; save(); renderSettings(); toast(S.settings.clientId ? 'Gmail connection saved' : 'Gmail disconnected'); });
$('#autoSend').addEventListener('change', async ev => {
  if (!ev.target.checked) { S.settings.autoSend = false; S.settings.consentAt = null; save(); renderSettings(); return toast('Automatic sending turned off'); }
  ev.target.checked = false;
  openDlg(`<h2>Allow automatic sending?</h2>
    <p>When a re-scan finds <b>a new breach</b>, BreachWatch will send a deletion request from your Gmail without asking first, as long as you have already confirmed that company's privacy address. You'll see every sent email in the Requests tab and in your Gmail "Sent" folder.</p>
    <p class="muted">You can withdraw this any time by switching it off.</p>
    <div class="btns"><button type="button" class="btn" id="y">I agree – turn on</button><button type="button" class="btn ghost" id="n">Keep off</button></div>`,
  b => { b.querySelector('#n').onclick = closeDlg; b.querySelector('#y').onclick = () => { S.settings.autoSend = true; S.settings.consentAt = Date.now(); save(); closeDlg(); renderSettings(); toast('Automatic sending is on'); }; });
});
$('#exportBtn').addEventListener('click', async () => { const txt = JSON.stringify(S); try { await navigator.clipboard.writeText(txt); toast('Backup copied – paste it somewhere safe'); } catch { const b = $('#ioBox'); b.hidden = false; b.value = txt; b.select(); } });
$('#importBtn').addEventListener('click', () => {
  const b = $('#ioBox'); if (b.hidden || !b.value.trim()) { b.hidden = false; b.value = ''; b.focus(); return toast('Paste your backup, then press Restore again'); }
  try { const d = JSON.parse(b.value); if (!Array.isArray(d.emails)) throw 0; S = Object.assign(blank(), d); S.settings = Object.assign(blank().settings, d.settings); save(); b.hidden = true; renderAll(); renderSettings(); toast('Restored'); } catch { toast('That backup is not valid'); }
});
$('#wipeBtn').addEventListener('click', () => openDlg(`<h2>Erase everything?</h2><p>This removes all addresses, breaches, requests and settings from this device. It can't be undone.</p><div class="btns"><button type="button" class="btn danger" id="y">Erase</button><button type="button" class="btn ghost" id="n">Cancel</button></div>`, b => { b.querySelector('#n').onclick = closeDlg; b.querySelector('#y').onclick = () => { S = blank(); save(); closeDlg(); renderAll(); renderSettings(); }; }));

addEventListener('hashchange', route);
route(); renderAll(); renderSettings(); initCounts();

/* re-check on open if last check is older than a day */
(async () => {
  const stale = S.emails.filter(e => !e.lastScan || Date.now() - e.lastScan > DAY);
  for (const e of stale) { await scanEmail(e, {quiet: true}); await sleep(1600); }
})();

if ('serviceWorker' in navigator && location.protocol === 'https:') navigator.serviceWorker.register('sw.js').catch(() => {});
}
