// Auth Sentinel page for Command Core. Reads this app's own owner-only routes. It can not answer a prompt.
import { useCallback, useEffect, useState } from 'react'
import { jsx as _jsx, jsxs as _jsxs } from 'react/jsx-runtime'

const API = '/api/apps/auth-sentinel'
const C = { card: 'var(--card, #1a1b26)', text: 'var(--text, #e2e8f0)', muted: 'var(--muted, #6b7280)', border: 'var(--border, #2d2f3d)',
  ok: 'var(--ok, #047857)', warn: 'var(--warn, #b45309)', danger: 'var(--danger, #b91c1c)' }
const S = {
  page: { padding: '20px 24px', color: C.text, maxWidth: '980px', display: 'flex', flexDirection: 'column', gap: '16px' },
  card: { background: C.card, border: `1px solid ${C.border}`, borderRadius: '8px', padding: '14px 16px' },
  row: { display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' },
  item: { borderTop: `1px solid ${C.border}`, padding: '8px 0', overflowWrap: 'anywhere' },
  muted: { color: C.muted, fontSize: '12px' }, h2: { fontSize: '15px', fontWeight: 600, margin: 0 },
  btn: { background: 'transparent', color: C.text, border: `1px solid ${C.border}`, borderRadius: '6px', padding: '4px 10px', fontSize: '12px', cursor: 'pointer' },
  input: { flex: 1, minWidth: '220px', background: 'transparent', color: C.text, border: `1px solid ${C.border}`, borderRadius: '6px', padding: '5px 8px', fontSize: '12px' },
  badge: (color) => ({ fontSize: '11px', padding: '1px 6px', borderRadius: '999px', border: `1px solid ${color}`, color }),
}
const LABELS = { notify: 'Notifications', watch_uac: 'Administrator prompts', watch_firewall: 'Windows Firewall', watch_webauthn: 'Passkeys', watch_credui: 'Windows Security' }
const STATES = { waiting: 'Waiting for you', asking_windows: 'Windows is asking', running: 'Running', done: 'Done', failed: 'Failed', declined: 'Declined', not_now: 'Later' }

async function call(path, body) {
  const r = await fetch(API + path, body ? { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) } : {})
  const data = await r.json().catch(() => ({}))
  if (!r.ok) throw new Error(typeof data.error === 'string' ? data.error : `HTTP ${r.status}`)
  return data
}
const when = (t) => { const d = new Date(String(t).replace(/([+-]\d\d)(\d\d)$/, '$1:$2')); return isNaN(d) ? '' : d.toLocaleString() }

export default function AuthSentinel() {
  const [data, setData] = useState(null)
  const [error, setError] = useState('')
  const [program, setProgram] = useState('')
  const [answer, setAnswer] = useState(null)
  const load = useCallback(() => call('/overview').then((d) => { setData(d); setError('') }, (e) => setError(e.message)), [])
  useEffect(() => { load(); const t = setInterval(() => { if (!document.hidden) load() }, 10000); return () => clearInterval(t) }, [load])
  const flip = (key) => call('/settings', { key, value: !data.settings[key] }).then(load, (e) => setError(e.message))
  const ask = (e) => { e.preventDefault(); setAnswer(null); call('/network?program=' + encodeURIComponent(program.trim().replace(/^"|"$/g, ''))).then(setAnswer, (x) => setError(x.message)) }
  const m = data?.monitor
  const alerts = (data?.alerts || []).filter((a) => a.title)
  return _jsxs('div', { style: S.page, children: [
    _jsx('h1', { style: { fontSize: '20px', margin: 0 }, children: 'Auth Sentinel' }),
    error && _jsx('div', { role: 'alert', style: { ...S.card, color: C.danger }, children: error }),
    !data && !error && _jsx('div', { style: S.muted, children: 'Loading' }),
    data && _jsxs('section', { style: S.card, children: [
      _jsxs('div', { style: S.row, children: [
        _jsx('h2', { style: S.h2, children: m.watching ? 'Watching' : 'Not watching' }),
        _jsx('span', { style: S.badge(m.watching ? C.ok : C.danger), children: m.watching ? `in ${m.host}` : m.why }),
        ...Object.entries(m.errors || {}).map(([k, v]) => _jsx('span', { style: S.badge(C.warn), children: `${k}: ${v}` }, k)),
        _jsx('span', { style: S.muted, children: `Version ${data.version}` })] }),
      _jsx('div', { style: { ...S.row, marginTop: '10px' }, children: Object.entries(LABELS).map(([k, label]) =>
        _jsx('button', { type: 'button', style: S.btn, 'aria-pressed': !!data.settings[k], onClick: () => flip(k), children: `${label}: ${data.settings[k] ? 'on' : 'off'}` }, k)) })] }),
    data && _jsxs('section', { style: S.card, children: [
      _jsx('h2', { style: S.h2, children: 'Will Windows Firewall ask?' }),
      _jsxs('form', { style: { ...S.row, marginTop: '10px' }, onSubmit: ask, children: [
        _jsx('input', { style: S.input, 'aria-label': 'Full path of a program', placeholder: 'C:\\tools\\adb.exe', value: program, onChange: (e) => setProgram(e.target.value) }),
        _jsx('button', { type: 'submit', style: S.btn, children: 'Check' })] }),
      answer && _jsx('div', { style: { marginTop: '8px' }, children: `${answer.windows_may_ask ? 'Yes, it may ask.' : 'No.'} Private networks: ${answer.private}. Public networks: ${answer.public}.` })] }),
    data && _jsxs('section', { style: S.card, children: [
      _jsx('h2', { style: S.h2, children: 'Requests for administrator rights' }),
      data.requests.length ? data.requests.map((r) => _jsxs('div', { style: S.item, children: [
        _jsxs('div', { style: S.row, children: [_jsx('strong', { children: r.title }), _jsx('span', { style: S.badge(r.state === 'waiting' ? C.warn : C.border), children: STATES[r.state] || r.state })] }),
        _jsx('div', { style: S.muted, children: `${r.by} · ${r.id} · ${when(r.at)}` }), _jsx('div', { children: r.why })] }, r.id)) : _jsx('div', { style: S.muted, children: 'None yet' })] }),
    data && _jsxs('section', { style: S.card, children: [
      _jsx('h2', { style: S.h2, children: 'Windows prompts' }),
      alerts.length ? alerts.map((a, i) => _jsxs('div', { style: S.item, children: [
        _jsx('strong', { children: a.title }), _jsx('div', { children: a.detail }), _jsx('div', { style: S.muted, children: when(a.ts) })] }, i)) : _jsx('div', { style: S.muted, children: 'None yet' })] }),
  ] })
}
