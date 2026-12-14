import { useEffect, useState } from 'react'

type Host = { hostname: string; os_name: string; os_version: string; arch: string; first_seen: string; last_seen: string; software_count: number; patch_count: number; pending_patches: number }
type Software = { hostname: string; name_raw: string; name_normalized: string; package_id: string; version?: string; publisher?: string; source: string }
type Patch = { hostname: string; id: string; title?: string; installed: boolean; reboot_pending: boolean; source: string; status?: string }
type Token = { id: number; label: string; created_at: string; expires_at: string; used_at?: string; used_by_hostname?: string }
type Audit = { at: string; actor: string; action: string; detail: string; source_ip: string }
type Cert = { fingerprint: string; hostname: string; issued_at: string; expires_at: string; revoked_at?: string }
// One change between two reports. The fleet endpoint adds `hostname` to each row.
type ChangeEvent = { kind: 'software' | 'patch'; id: string; source: string; event: 'added' | 'removed' | 'version_changed'; from_version?: string; to_version?: string; at: string; hostname?: string }
type EventsResponse = { events: ChangeEvent[] }

// `YYYY-MM-DD` for a day counted from today, for the date inputs.
function dayOffset(days: number) {
  return new Date(Date.now() + days * 864e5).toISOString().slice(0, 10)
}

// The API says `version_changed`; the table says "changed" and colours the row.
function changeLabel(event: ChangeEvent['event']) {
  return event === 'version_changed' ? 'changed' : event
}
function changeColour(event: ChangeEvent['event']) {
  return event === 'removed' ? 'darkred' : event === 'version_changed' ? '#8a5a00' : 'darkgreen'
}

async function api(path: string, init?: RequestInit) {
  const r = await fetch(path, { credentials: 'include', ...init })
  if (r.status === 401) throw new Error('not logged in')
  if (!r.ok) {
    // The server answers {"error": "..."} for a failure; show that message, not
    // the JSON wrapper.
    const text = await r.text()
    let msg = text
    try { const body = JSON.parse(text); if (typeof body?.error === 'string') msg = body.error } catch { /* not JSON */ }
    throw new Error(msg)
  }
  return r.json()
}

export default function App() {
  const [loggedIn, setLoggedIn] = useState(false)
  const [user, setUser] = useState('')
  const [pass, setPass] = useState('')
  const [err, setErr] = useState('')
  const [tab, setTab] = useState<'hosts' | 'history' | 'software' | 'patches' | 'tokens' | 'audit'>('hosts')
  const [hosts, setHosts] = useState<Host[]>([])
  const [selected, setSelected] = useState<string | null>(null)
  const [detail, setDetail] = useState<{ agent_version?: string; collectors?: Record<string, string>; software: Software[]; patches: Patch[] } | null>(null)
  const [q, setQ] = useState('')
  const [software, setSoftware] = useState<Software[]>([])
  const [patchFilter, setPatchFilter] = useState('')
  const [patches, setPatches] = useState<Patch[]>([])
  const [tokens, setTokens] = useState<Token[]>([])
  const [certs, setCerts] = useState<Cert[]>([])
  const [audit, setAudit] = useState<Audit[]>([])
  const [newToken, setNewToken] = useState('')
  const [tokenLabel, setTokenLabel] = useState('')
  const [historyScope, setHistoryScope] = useState<'host' | 'fleet'>('host')
  const [historyHost, setHistoryHost] = useState('')
  const [historyFrom, setHistoryFrom] = useState(() => dayOffset(-6))
  const [historyTo, setHistoryTo] = useState(() => dayOffset(0))
  const [historyChange, setHistoryChange] = useState('')
  const [historyName, setHistoryName] = useState('')
  const [history, setHistory] = useState<ChangeEvent[] | null>(null)
  const [historyErr, setHistoryErr] = useState('')

  async function login(e: React.FormEvent) {
    e.preventDefault()
    setErr('')
    try {
      await api('/api/v1/admin/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ username: user || 'admin', password: pass }) })
      setLoggedIn(true)
    } catch (e) { setErr('Login failed — check username / password.') }
  }

  async function loadAll() {
    try {
      setHosts(await api('/api/v1/hosts'))
      setPatches(await api('/api/v1/patches'))
      setTokens(await api('/api/v1/admin/tokens'))
      setCerts(await api('/api/v1/admin/certs'))
      setAudit(await api('/api/v1/audit'))
    } catch { setLoggedIn(false) }
  }
  useEffect(() => { if (loggedIn) loadAll() }, [loggedIn])
  useEffect(() => { if (selected) api(`/api/v1/hosts/${encodeURIComponent(selected)}`).then(setDetail).catch(() => setDetail(null)) }, [selected])

  async function searchSoftware() { setSoftware(await api(`/api/v1/software?q=${encodeURIComponent(q)}`)) }
  async function filterPatches() { setPatches(await api(`/api/v1/patches${patchFilter ? `?status=${patchFilter}` : ''}`)) }
  async function createToken() {
    const r = await api('/api/v1/admin/tokens', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ label: tokenLabel, expires_hours: 24 }) })
    setNewToken(r.token)
    setTokenLabel('')
    loadAll()
  }
  async function revokeToken(id: number) { await api(`/api/v1/admin/tokens/${id}/revoke`, { method: 'POST' }); loadAll() }
  async function revokeCert(fp: string) { await api(`/api/v1/admin/certs/${encodeURIComponent(fp)}/revoke`, { method: 'POST' }); loadAll() }

  // The fleet query, from the form as it stands: the table shows it and the CSV
  // link downloads it, so the two cannot disagree.
  const fleetParams = new URLSearchParams({
    from: `${historyFrom}T00:00:00Z`,
    to: `${historyTo}T23:59:59Z`,
  })
  if (historyChange) fleetParams.set('event', historyChange)
  if (historyName.trim()) fleetParams.set('q', historyName.trim())

  // One host: asks the per-host endpoint. All hosts: asks the fleet endpoint
  // with the date range, the change and the name filter. The effect below loads
  // on a scope, host or change change; the dates and the name wait for Refresh.
  async function loadHistory() {
    setHistoryErr('')
    setHistory(null) // null is "loading": the previous answer must not show here
    try {
      if (fleet) {
        const qs = new URLSearchParams(fleetParams)
        qs.set('limit', '500')
        const r: EventsResponse = await api(`/api/v1/events?${qs}`)
        setHistory(r.events)
      } else {
        const r: EventsResponse = await api(`/api/v1/hosts/${encodeURIComponent(historyTarget)}/events?limit=200`)
        setHistory(r.events)
      }
    } catch (e) {
      setHistoryErr(e instanceof Error ? e.message : String(e))
    }
  }
  // The host chosen in the picker, else the one open in the list, else the first.
  const historyTarget = historyHost || selected || hosts[0]?.hostname || ''
  const fleet = historyScope === 'fleet'
  useEffect(() => {
    if (loggedIn && tab === 'history' && (fleet || historyTarget)) loadHistory()
  }, [loggedIn, tab, fleet, historyTarget, historyChange])

  if (!loggedIn) {
    return <main style={{ maxWidth: 420, margin: '80px auto', fontFamily: 'system-ui, sans-serif' }}>
      <h1>fleetinv</h1>
      <p>Read-only software + patch inventory. Sign in with the break-glass admin account.</p>
      <form onSubmit={login}>
        <p><label>Username<br /><input value={user} placeholder="admin" onChange={e => setUser(e.target.value)} /></label></p>
        <p><label>Password<br /><input type="password" value={pass} onChange={e => setPass(e.target.value)} /></label></p>
        {err && <p style={{ color: 'darkred' }}>{err}</p>}
        <button type="submit">Sign in</button>
      </form>
      <p style={{ color: '#666', fontSize: 13 }}>Visibility only — this tool cannot install, remove or update anything.</p>
    </main>
  }

  const pendingTotal = hosts.reduce((n, h) => n + h.pending_patches, 0)
  const unknownPatches = patches.filter(p => p.status === 'unknown').length

  return <main style={{ maxWidth: 1100, margin: '20px auto', fontFamily: 'system-ui, sans-serif', padding: '0 16px' }}>
    <header style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'baseline' }}>
      <h1>fleetinv</h1>
      <span>{hosts.length} host(s) · {pendingTotal} pending patch(es) · {unknownPatches} unknown · <a href="/api/v1/export.csv">CSV export</a> · <button onClick={async () => { await api('/api/v1/admin/logout', { method: 'POST' }); setLoggedIn(false) }}>Sign out</button></span>
    </header>
    <nav style={{ display: 'flex', gap: 8, marginBottom: 16 }}>
      {(['hosts', 'history', 'software', 'patches', 'tokens', 'audit'] as const).map(t => (
        <button key={t} onClick={() => setTab(t)} style={{ fontWeight: tab === t ? 'bold' : 'normal', textTransform: 'capitalize' }}>{t}</button>
      ))}
      <button onClick={loadAll}>Refresh</button>
    </nav>

    {tab === 'hosts' && <>
      <table style={{ width: '100%', borderCollapse: 'collapse' }}>
        <thead><tr><th align="left">Host</th><th align="left">OS</th><th align="left">Last seen</th><th>Software</th><th>Patches</th><th>Pending</th></tr></thead>
        <tbody>{hosts.map(h => (
          <tr key={h.hostname} onClick={() => setSelected(h.hostname)} style={{ cursor: 'pointer', background: selected === h.hostname ? '#eef' : undefined }}>
            <td>{h.hostname}</td><td>{h.os_name} {h.os_version} ({h.arch})</td><td>{h.last_seen}</td>
            <td align="center">{h.software_count}</td><td align="center">{h.patch_count}</td><td align="center">{h.pending_patches}</td>
          </tr>))}
        </tbody>
      </table>
      {hosts.length === 0 && <p>No hosts yet. Create an enrollment token (Tokens tab), copy it to a host, and run the agent with <code>--enroll</code>.</p>}
      {selected && detail && <section>
        <h2>{selected} <button onClick={() => { setHistoryHost(selected); setHistoryScope('host'); setTab('history') }}>Show history</button></h2>
        <p style={{ color: '#555', fontSize: 13 }}>Agent version: {detail.agent_version || 'not reported'}</p>
        <h3>Collector status</h3>
        <p style={{ color: '#555', fontSize: 13 }}>
          "ok (0 …)" means the source was checked and had nothing; "not installed" means the tool is not on the host;
          "unknown: …" is a failure, with its reason.
        </p>
        {Object.keys(detail.collectors || {}).length === 0
          ? <p style={{ color: '#666', fontSize: 13 }}>No collector status for this host yet — it has not reported since the server was upgraded.</p>
          : <table style={{ width: '100%', borderCollapse: 'collapse' }}>
              <thead><tr><th align="left">Collector</th><th align="left">Status</th></tr></thead>
              <tbody>{Object.entries(detail.collectors || {}).sort(([a], [b]) => a.localeCompare(b)).map(([k, v]) => (
                <tr key={k}>
                  <td>{k}</td>
                  <td style={{ color: v.startsWith('unknown') ? 'darkred' : undefined }}>{v}</td>
                </tr>
              ))}</tbody>
            </table>}
        <h3>Software ({detail.software.length})</h3>
        <table style={{ width: '100%', borderCollapse: 'collapse' }}>
          <thead><tr><th align="left">Name</th><th align="left">Version</th><th align="left">Publisher</th><th align="left">Source</th></tr></thead>
          <tbody>{detail.software.map((s, i) => <tr key={i}><td>{s.name_normalized}</td><td>{s.version || ''}</td><td>{s.publisher || ''}</td><td>{s.source}</td></tr>)}</tbody>
        </table>
        <h3>Patches ({detail.patches.length})</h3>
        <table style={{ width: '100%', borderCollapse: 'collapse' }}>
          <thead><tr><th align="left">ID</th><th align="left">Status</th><th align="left">Source</th><th>Reboot?</th></tr></thead>
          <tbody>{detail.patches.map((p, i) => <tr key={i}><td>{p.id}</td><td>{p.status || (p.installed ? 'installed' : 'pending')}</td><td>{p.source}</td><td align="center">{p.reboot_pending ? 'yes' : ''}</td></tr>)}</tbody>
        </table>
      </section>}
    </>}

    {tab === 'software' && <>
      <p><input value={q} onChange={e => setQ(e.target.value)} placeholder="Search software across the fleet…" style={{ width: 320 }} /> <button onClick={searchSoftware}>Search</button></p>
      <table style={{ width: '100%', borderCollapse: 'collapse' }}>
        <thead><tr><th align="left">Host</th><th align="left">Software</th><th align="left">Version</th><th align="left">Source</th></tr></thead>
        <tbody>{software.map((s, i) => <tr key={i}><td>{s.hostname}</td><td>{s.name_normalized}</td><td>{s.version || ''}</td><td>{s.source}</td></tr>)}</tbody>
      </table>
    </>}

    {tab === 'patches' && <>
      <p><select value={patchFilter} onChange={e => setPatchFilter(e.target.value)}>
        <option value="">All statuses</option><option value="pending">Pending</option><option value="installed">Installed</option><option value="unknown">Unknown</option>
      </select> <button onClick={filterPatches}>Filter</button> — “unknown” means the agent could not determine status; it is never assumed patched.</p>
      <table style={{ width: '100%', borderCollapse: 'collapse' }}>
        <thead><tr><th align="left">Host</th><th align="left">Patch</th><th align="left">Status</th><th align="left">Source</th><th>Reboot?</th></tr></thead>
        <tbody>{patches.map((p, i) => <tr key={i}><td>{p.hostname}</td><td>{p.id} {p.title || ''}</td><td>{p.status || (p.installed ? 'installed' : 'pending')}</td><td>{p.source}</td><td align="center">{p.reboot_pending ? 'yes' : ''}</td></tr>)}</tbody>
      </table>
    </>}

    {tab === 'tokens' && <>
      <h2>Enrollment tokens</h2>
      <p><input value={tokenLabel} onChange={e => setTokenLabel(e.target.value)} placeholder="Label, e.g. web01" /> <button onClick={createToken}>Create one-time token (24h)</button></p>
      {newToken && <p><strong>Copy this token now — it is shown once:</strong> <code>{newToken}</code><br />On the host, run the agent binary (the fleet CA is embedded in it, nothing else to copy): <code>fleetinv-agent --server-url https://&lt;server&gt;:8443 --enroll {newToken}</code></p>}
      <table style={{ width: '100%', borderCollapse: 'collapse' }}>
        <thead><tr><th align="left">Label</th><th align="left">Created</th><th align="left">Expires</th><th align="left">Used by</th><th></th></tr></thead>
        <tbody>{tokens.map(t => <tr key={t.id}><td>{t.label}</td><td>{t.created_at}</td><td>{t.expires_at}</td><td>{t.used_by_hostname || (t.used_at ? 'yes' : '—')}</td><td><button onClick={() => revokeToken(t.id)}>Revoke</button></td></tr>)}</tbody>
      </table>
      <h2>Client certificates</h2>
      <table style={{ width: '100%', borderCollapse: 'collapse' }}>
        <thead><tr><th align="left">Host</th><th align="left">Issued</th><th align="left">Expires (90d)</th><th align="left">Revoked</th><th></th></tr></thead>
        <tbody>{certs.map(c => <tr key={c.fingerprint}><td>{c.hostname}</td><td>{c.issued_at}</td><td>{c.expires_at}</td><td>{c.revoked_at || '—'}</td><td>{!c.revoked_at && <button onClick={() => revokeCert(c.fingerprint)}>Revoke</button>}</td></tr>)}</tbody>
      </table>
    </>}

    {tab === 'history' && <>
      <h2>Change history</h2>
      <p style={{ color: '#555', fontSize: 13 }}>
        One row per change between two reports: a package or patch added, removed or with a different version.
        A host that reported the same inventory twice has no new rows. Newest first: one host shows up to 200 rows,
        all hosts up to 500. "Download CSV" gives the same rows for the dates and filters above.
      </p>
      {hosts.length === 0 && !fleet
        ? <p>No hosts yet. Enroll one (Tokens tab) and its events appear here after its second report.</p>
        : <>
          <p>
            <select aria-label="Scope" value={historyScope} onChange={e => setHistoryScope(e.target.value as 'host' | 'fleet')}>
              <option value="host">One host</option>
              <option value="fleet">All hosts</option>
            </select>{' '}
            {fleet
              ? <>
                <label>From <input type="date" value={historyFrom} onChange={e => setHistoryFrom(e.target.value)} /></label>{' '}
                <label>To <input type="date" value={historyTo} onChange={e => setHistoryTo(e.target.value)} /></label>{' '}
                <select aria-label="Change" value={historyChange} onChange={e => setHistoryChange(e.target.value)}>
                  <option value="">Any change</option>
                  <option value="added">Added</option>
                  <option value="removed">Removed</option>
                  <option value="version_changed">Changed version</option>
                </select>{' '}
                <input aria-label="Package or patch" value={historyName} placeholder="Package or patch contains…"
                  onChange={e => setHistoryName(e.target.value)} />{' '}
              </>
              : <select aria-label="Host" value={historyTarget} onChange={e => setHistoryHost(e.target.value)}>
                {hosts.map(h => <option key={h.hostname} value={h.hostname}>{h.hostname}</option>)}
              </select>}
            {' '}<button onClick={() => loadHistory()}>Refresh</button>
            {fleet && <>{' '}<a href={`/api/v1/events.csv?${fleetParams}`}>Download CSV</a></>}
            {history && history.length > 0 && <span style={{ color: '#666', fontSize: 13 }}>
              {' '}— {history.length} event(s){fleet && history.length === 500 ? ' (first 500)' : ''}
            </span>}
          </p>
          {historyErr ? <p style={{ color: 'darkred' }}>{historyErr}</p>
            : history === null ? <p>Loading…</p>
            : history.length === 0 ? <p>No change events {fleet ? 'in this range' : 'for this host yet'}.</p>
            : <table style={{ width: '100%', borderCollapse: 'collapse' }}>
              <thead><tr>{fleet && <th align="left">Host</th>}<th align="left">When</th><th align="left">Change</th><th align="left">Kind</th><th align="left">Package / patch</th><th align="left">From</th><th align="left">To</th><th align="left">Source</th></tr></thead>
              <tbody>{history.map(e => (
                <tr key={`${e.at}-${e.hostname ?? ''}-${e.kind}-${e.id}-${e.source}`}>
                  {fleet && <td>{e.hostname}</td>}
                  <td>{e.at}</td>
                  <td style={{ color: changeColour(e.event) }}>{changeLabel(e.event)}</td>
                  <td>{e.kind}</td>
                  <td>{e.id}</td>
                  <td>{e.from_version || '—'}</td>
                  <td>{e.to_version || '—'}</td>
                  <td>{e.source}</td>
                </tr>))}</tbody>
            </table>}
        </>}
    </>}

    {tab === 'audit' && <>
      <h2>Audit log</h2>
      <p>Every login, token action, enrollment and report is logged with actor, time and source IP. Note: v1 has one shared break-glass admin, so audit shows the account, not which person used it.</p>
      <table style={{ width: '100%', borderCollapse: 'collapse' }}>
        <thead><tr><th align="left">When</th><th align="left">Actor</th><th align="left">Action</th><th align="left">Detail</th><th align="left">IP</th></tr></thead>
        <tbody>{audit.map((a, i) => <tr key={i}><td>{a.at}</td><td>{a.actor}</td><td>{a.action}</td><td>{a.detail}</td><td>{a.source_ip}</td></tr>)}</tbody>
      </table>
    </>}
  </main>
}
