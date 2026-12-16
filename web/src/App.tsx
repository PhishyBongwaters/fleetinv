import { useEffect, useState } from 'react'
import './index.css'

type Host = { hostname: string; os_name: string; os_version: string; arch: string; first_seen: string; last_seen: string; software_count: number; patch_count: number; pending_patches: number }
type Software = { hostname: string; name_raw: string; name_normalized: string; package_id: string; version?: string; publisher?: string; source: string }
type Patch = { hostname: string; id: string; title?: string; installed: boolean; reboot_pending: boolean; source: string; status?: string }
type Token = { id: number; label: string; created_at: string; expires_at: string; used_at?: string; used_by_hostname?: string }
type Audit = { at: string; actor: string; action: string; detail: string; source_ip: string }
type Cert = { fingerprint: string; hostname: string; issued_at: string; expires_at: string; revoked_at?: string }
// One change between two reports. The fleet endpoint adds `hostname` to each row.
type ChangeEvent = { kind: 'software' | 'patch'; id: string; source: string; event: 'added' | 'removed' | 'version_changed'; from_version?: string; to_version?: string; at: string; hostname?: string }
type EventsResponse = { events: ChangeEvent[] }
// CVE module (off unless FLEETINV_CVE_ENABLED): summary gates the tab.
type VulnSummary = { enabled: boolean; api_key_set?: boolean; sync_running?: boolean; last_sync?: string; last_error?: string; findings_by_state?: Record<string, number>; hosts_affected?: number; mappings_enabled?: number }
type VulnGroup = { label: string; installed_version: string; fixed_version?: string; state: 'confirmed' | 'possible' | 'unknown'; cve_count: number; max_cvss?: number; hosts: string[]; pending_patch: boolean; first_seen: string }
type VulnCoverage = { software_rows: number; mapped_targets: number; mappings_matching: number; mappings_enabled: number; unmapped_library_packages: number; top_unmapped: { package_id: string; source: string; hosts: number; rows: number }[] }

function vulnBadge(state: VulnGroup['state']) {
  return state === 'confirmed' ? 'badge bad' : state === 'possible' ? 'badge warn' : 'badge dim'
}
function cvssBadge(score?: number) {
  if (score === undefined || score === null) return 'badge dim'
  return score >= 9 ? 'badge bad' : score >= 7 ? 'badge warn' : 'badge info'
}

// `YYYY-MM-DD` for a day counted from today, for the date inputs.
function dayOffset(days: number) {
  return new Date(Date.now() + days * 864e5).toISOString().slice(0, 10)
}

// The API says `version_changed`; the table says "changed".
function changeLabel(event: ChangeEvent['event']) {
  return event === 'version_changed' ? 'changed' : event
}
function changeBadge(event: ChangeEvent['event']) {
  return event === 'removed' ? 'badge bad' : event === 'version_changed' ? 'badge warn' : 'badge ok'
}

// Patch severity at a glance: nothing pending is good, a handful is a
// patch window away, a pile means the host is drifting.
function pendingBadge(n: number) {
  return n === 0 ? 'badge ok' : n <= 10 ? 'badge warn' : 'badge bad'
}
function pendingLabel(n: number) {
  return n === 0 ? 'patched' : `${n} pending`
}

// A host that stopped reporting is the loudest signal on the page:
// fresh under a day, stale under a week, silent past that.
function seenState(lastSeen: string): 'ok' | 'warn' | 'bad' {
  const age = Date.now() - Date.parse(lastSeen)
  if (Number.isNaN(age) || age > 7 * 864e5) return 'bad'
  return age > 36 * 36e5 ? 'warn' : 'ok'
}
function relativeTime(iso: string) {
  const age = Date.now() - Date.parse(iso)
  if (Number.isNaN(age)) return iso
  const mins = Math.round(age / 6e4)
  if (mins < 2) return 'just now'
  if (mins < 60) return `${mins}m ago`
  const hours = Math.round(mins / 60)
  if (hours < 48) return `${hours}h ago`
  return `${Math.round(hours / 24)}d ago`
}

function patchBadge(p: Patch) {
  const s = p.status || (p.installed ? 'installed' : 'pending')
  const cls = s === 'installed' ? 'badge ok' : s === 'pending' ? 'badge warn' : 'badge bad'
  return <span className={cls}>{s}</span>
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
  const [tab, setTab] = useState<'hosts' | 'vuln' | 'history' | 'software' | 'patches' | 'tokens' | 'audit'>('hosts')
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
  const [vuln, setVuln] = useState<VulnSummary | null>(null)
  const [vulnGroups, setVulnGroups] = useState<VulnGroup[]>([])
  const [vulnCoverage, setVulnCoverage] = useState<VulnCoverage | null>(null)
  const [vulnErr, setVulnErr] = useState('')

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
      // The CVE tab exists only while the module is on.
      const summary: VulnSummary = await api('/api/v1/vuln/summary')
      setVuln(summary)
      if (summary.enabled) {
        setVulnGroups((await api('/api/v1/vuln/groups')).groups)
        setVulnCoverage(await api('/api/v1/vuln/coverage'))
      }
    } catch { setLoggedIn(false) }
  }
  useEffect(() => { if (loggedIn) loadAll() }, [loggedIn])
  useEffect(() => { if (selected) api(`/api/v1/hosts/${encodeURIComponent(selected)}`).then(setDetail).catch(() => setDetail(null)) }, [selected])

  async function syncVuln() {
    setVulnErr('')
    try {
      await api('/api/v1/vuln/sync', { method: 'POST' })
      loadAll()
    } catch (e) { setVulnErr(e instanceof Error ? e.message : String(e)) }
  }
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
    return <div className="login-wrap">
      <form className="login-card" onSubmit={login}>
        <div className="brand">fleetinv<span className="dot">.</span></div>
        <p className="muted">Read-only software + patch inventory. Sign in with the break-glass admin account.</p>
        <label>Username<input value={user} placeholder="admin" autoComplete="username" onChange={e => setUser(e.target.value)} /></label>
        <label>Password<input type="password" value={pass} autoComplete="current-password" onChange={e => setPass(e.target.value)} /></label>
        {err && <p className="error">{err}</p>}
        <button className="btn primary" type="submit">Sign in</button>
        <p className="faint" style={{ marginTop: 16 }}>Visibility only — this tool cannot install, remove or update anything.</p>
      </form>
    </div>
  }

  const pendingTotal = hosts.reduce((n, h) => n + h.pending_patches, 0)
  const unknownPatches = patches.filter(p => p.status === 'unknown').length
  const staleHosts = hosts.filter(h => seenState(h.last_seen) !== 'ok').length
  const rebootHosts = new Set(patches.filter(p => p.reboot_pending).map(p => p.hostname)).size

  return <main className="shell">
    <header className="topbar">
      <div className="brand">fleetinv<span className="dot">.</span></div>
      <span className="muted">read-only patch + software inventory</span>
      <span className="spacer" />
      <a href="/api/v1/export.csv">CSV export</a>
      <button className="btn small" onClick={loadAll}>Refresh</button>
      <button className="btn small" onClick={async () => { await api('/api/v1/admin/logout', { method: 'POST' }); setLoggedIn(false) }}>Sign out</button>
    </header>

    <section className="stats">
      <div className="stat"><div className="num">{hosts.length}</div><div className="lbl">Hosts reporting</div></div>
      <div className={`stat ${pendingTotal === 0 ? 'ok' : pendingTotal <= 25 ? 'warn' : 'bad'}`}>
        <div className="num">{pendingTotal}</div><div className="lbl">Pending patches</div>
      </div>
      <div className={`stat ${unknownPatches === 0 ? 'ok' : 'bad'}`}>
        <div className="num">{unknownPatches}</div><div className="lbl">Unknown status</div>
      </div>
      <div className={`stat ${staleHosts === 0 ? 'ok' : 'warn'}`}>
        <div className="num">{staleHosts}</div><div className="lbl">Stale hosts (&gt;36h)</div>
      </div>
      <div className={`stat ${rebootHosts === 0 ? 'ok' : 'warn'}`}>
        <div className="num">{rebootHosts}</div><div className="lbl">Awaiting reboot</div>
      </div>
    </section>

    <nav className="tabs">
      {(['hosts', ...(vuln?.enabled ? ['vuln' as const] : []), 'history', 'software', 'patches', 'tokens', 'audit'] as const).map(t => (
        <button key={t} className={`tab ${tab === t ? 'active' : ''}`} onClick={() => setTab(t)}>{t}</button>
      ))}
    </nav>

    {tab === 'hosts' && <>
      {hosts.length === 0
        ? <div className="panel"><p>No hosts yet. Create an enrollment token (Tokens tab), copy it to a host, and run the agent with <code>--enroll</code>.</p></div>
        : <div className="hosts">{hosts.map(h => (
          <button key={h.hostname} className={`host-card ${selected === h.hostname ? 'selected' : ''}`}
            onClick={() => setSelected(selected === h.hostname ? null : h.hostname)}>
            <div className="name">
              <span className={`dot-status ${seenState(h.last_seen)}`} />
              {h.hostname}
              <span className="spacer" style={{ flex: 1 }} />
              <span className={pendingBadge(h.pending_patches)}>{pendingLabel(h.pending_patches)}</span>
            </div>
            <div className="os" title={`${h.os_name} ${h.os_version} (${h.arch})`}>{h.os_name} {h.os_version} ({h.arch})</div>
            <div className="meta">
              <div><div className="v">{h.software_count}</div><div className="k">Software</div></div>
              <div><div className="v">{h.patch_count}</div><div className="k">Patches</div></div>
              <div><div className="v">{h.pending_patches}</div><div className="k">Pending</div></div>
            </div>
            <div className="seen">Last seen {relativeTime(h.last_seen)} <span className="faint">({h.last_seen})</span></div>
          </button>))}
        </div>}
      {selected && detail && <section className="panel">
        <h2>{selected}{' '}
          <button className="btn small" onClick={() => { setHistoryHost(selected); setHistoryScope('host'); setTab('history') }}>Show history</button>
        </h2>
        <p className="muted">Agent version: {detail.agent_version || 'not reported'}</p>
        <h3>Collector status</h3>
        <p className="muted">
          "ok (0 …)" means the source was checked and had nothing; "not installed" means the tool is not on the host;
          "unknown: …" is a failure, with its reason.
        </p>
        {Object.keys(detail.collectors || {}).length === 0
          ? <p className="muted">No collector status for this host yet — it has not reported since the server was upgraded.</p>
          : <div className="table-wrap"><table>
              <thead><tr><th>Collector</th><th>Status</th></tr></thead>
              <tbody>{Object.entries(detail.collectors || {}).sort(([a], [b]) => a.localeCompare(b)).map(([k, v]) => (
                <tr key={k}>
                  <td className="mono">{k}</td>
                  <td>{v.startsWith('unknown')
                    ? <span className="badge bad">{v}</span>
                    : v.startsWith('not installed')
                      ? <span className="badge dim">{v}</span>
                      : <span className="badge ok">{v}</span>}</td>
                </tr>
              ))}</tbody>
            </table></div>}
        <h3>Patches ({detail.patches.length})</h3>
        <div className="table-wrap"><table>
          <thead><tr><th>ID</th><th>Title</th><th>Status</th><th>Source</th><th className="num">Reboot?</th></tr></thead>
          <tbody>{detail.patches.map((p, i) => (
            <tr key={i}>
              <td className="mono">{p.id}</td><td>{p.title || ''}</td><td>{patchBadge(p)}</td>
              <td><span className="badge dim">{p.source}</span></td>
              <td className="num">{p.reboot_pending ? <span className="badge warn">reboot</span> : ''}</td>
            </tr>))}</tbody>
        </table></div>
        <h3>Software ({detail.software.length})</h3>
        <div className="table-wrap"><table>
          <thead><tr><th>Name</th><th>Version</th><th>Publisher</th><th>Source</th></tr></thead>
          <tbody>{detail.software.map((s, i) => (
            <tr key={i}><td>{s.name_normalized}</td><td className="mono">{s.version || ''}</td><td>{s.publisher || ''}</td>
            <td><span className="badge dim">{s.source}</span></td></tr>))}</tbody>
        </table></div>
      </section>}
    </>}

    {tab === 'software' && <>
      <div className="toolbar">
        <input className="grow" value={q} onChange={e => setQ(e.target.value)}
          onKeyDown={e => { if (e.key === 'Enter') searchSoftware() }}
          placeholder="Search software across the fleet…" />
        <button className="btn primary" onClick={searchSoftware}>Search</button>
        {software.length > 0 && <span className="muted">{software.length} result(s)</span>}
      </div>
      <div className="table-wrap"><table>
        <thead><tr><th>Host</th><th>Software</th><th>Version</th><th>Publisher</th><th>Source</th></tr></thead>
        <tbody>{software.map((s, i) => (
          <tr key={i}><td>{s.hostname}</td><td>{s.name_normalized}</td><td className="mono">{s.version || ''}</td>
          <td>{s.publisher || ''}</td><td><span className="badge dim">{s.source}</span></td></tr>))}</tbody>
      </table></div>
    </>}

    {tab === 'patches' && <>
      <div className="toolbar">
        <select value={patchFilter} onChange={e => setPatchFilter(e.target.value)}>
          <option value="">All statuses</option><option value="pending">Pending</option>
          <option value="installed">Installed</option><option value="unknown">Unknown</option>
        </select>
        <button className="btn primary" onClick={filterPatches}>Filter</button>
        <span className="muted">“Unknown” means the agent could not determine status; it is never assumed patched.</span>
      </div>
      <div className="table-wrap"><table>
        <thead><tr><th>Host</th><th>Patch</th><th>Status</th><th>Source</th><th className="num">Reboot?</th></tr></thead>
        <tbody>{patches.map((p, i) => (
          <tr key={i}><td>{p.hostname}</td><td className="mono">{p.id}{p.title ? <span style={{ fontFamily: 'inherit' }}> — {p.title}</span> : ''}</td>
          <td>{patchBadge(p)}</td><td><span className="badge dim">{p.source}</span></td>
          <td className="num">{p.reboot_pending ? <span className="badge warn">reboot</span> : ''}</td></tr>))}</tbody>
      </table></div>
    </>}

    {tab === 'tokens' && <>
      <h2>Enrollment tokens</h2>
      <div className="toolbar">
        <input className="grow" value={tokenLabel} onChange={e => setTokenLabel(e.target.value)} placeholder="Label, e.g. web01" />
        <button className="btn primary" onClick={createToken}>Create one-time token (24h)</button>
      </div>
      {newToken && <div className="token-box">
        <strong>Copy this token now — it is shown once:</strong> <code>{newToken}</code>
        <p className="muted" style={{ marginBottom: 0 }}>On the host, run the agent binary — the fleet CA and server URL are embedded in it, nothing else to copy or configure:
        {' '}<code>fleetinv-agent --enroll {newToken}</code></p>
      </div>}
      <div className="table-wrap"><table>
        <thead><tr><th>Label</th><th>Created</th><th>Expires</th><th>Used by</th><th></th></tr></thead>
        <tbody>{tokens.map(t => (
          <tr key={t.id}><td>{t.label}</td><td className="mono">{t.created_at}</td><td className="mono">{t.expires_at}</td>
          <td>{t.used_by_hostname ? <span className="badge info">{t.used_by_hostname}</span> : t.used_at ? 'yes' : <span className="badge ok">unused</span>}</td>
          <td><button className="btn small danger" onClick={() => revokeToken(t.id)}>Revoke</button></td></tr>))}</tbody>
      </table></div>
      <h2>Client certificates</h2>
      <div className="table-wrap"><table>
        <thead><tr><th>Host</th><th>Issued</th><th>Expires (90d)</th><th>Revoked</th><th></th></tr></thead>
        <tbody>{certs.map(c => (
          <tr key={c.fingerprint}><td>{c.hostname}</td><td className="mono">{c.issued_at}</td><td className="mono">{c.expires_at}</td>
          <td>{c.revoked_at ? <span className="badge bad">{c.revoked_at}</span> : <span className="badge ok">active</span>}</td>
          <td>{!c.revoked_at && <button className="btn small danger" onClick={() => revokeCert(c.fingerprint)}>Revoke</button>}</td></tr>))}</tbody>
      </table></div>
    </>}

    {tab === 'vuln' && vuln?.enabled && <>
      <h2>CVE exposure</h2>
      <p className="muted">
        NVD lookup for mapped products, grouped by upgrade action.
        <strong> Confirmed</strong> = vendor package inside a CVE's version range.
        <strong> Possible</strong> = distro package whose upstream version is in range; a backported fix may already cover it, so a pending patch is the actionable signal.
        CVEs whose NVD criteria carry no version range grade <em>unknown</em> and are never counted here
        ({vuln.findings_by_state?.unknown ?? 0} right now).
      </p>
      <div className="toolbar">
        <button className="btn primary" onClick={syncVuln} disabled={vuln.sync_running}>
          {vuln.sync_running ? 'Sync running…' : 'Sync now'}
        </button>
        <span className="muted">
          Last sync {vuln.last_sync ? `${relativeTime(vuln.last_sync)} (${vuln.last_sync})` : 'never'} ·
          {' '}{vuln.findings_by_state?.confirmed ?? 0} confirmed · {vuln.findings_by_state?.possible ?? 0} possible ·
          {' '}{vuln.hosts_affected ?? 0} host(s) affected · NVD key {vuln.api_key_set ? 'set' : 'not set (keyless pacing)'}
        </span>
      </div>
      {vuln.last_error && <p className="error">Last sync error: {vuln.last_error}</p>}
      {vulnErr && <p className="error">{vulnErr}</p>}
      {vulnGroups.length === 0
        ? <div className="panel"><p>No confirmed or possible findings. Either the fleet is clean for every mapped product, or no sync has landed yet — check the last-sync time above.</p></div>
        : <div className="table-wrap"><table>
          <thead><tr><th>Product</th><th>Installed</th><th>Fixed in</th><th>State</th><th className="num">CVEs</th><th className="num">Max CVSS</th><th>Hosts</th><th>Pending patch</th></tr></thead>
          <tbody>{vulnGroups.map((g, i) => (
            <tr key={i}>
              <td>{g.label}</td>
              <td className="mono">{g.installed_version}</td>
              <td className="mono">{g.fixed_version || '—'}</td>
              <td><span className={vulnBadge(g.state)}>{g.state}</span></td>
              <td className="num">{g.cve_count}</td>
              <td className="num"><span className={cvssBadge(g.max_cvss)}>{g.max_cvss?.toFixed(1) ?? '—'}</span></td>
              <td>{g.hosts.join(', ')}</td>
              <td>{g.pending_patch ? <span className="badge warn">pending</span> : ''}</td>
            </tr>))}</tbody>
        </table></div>}
      {vulnCoverage && <>
        <h3>Mapping coverage</h3>
        <p className="muted">
          {vulnCoverage.mappings_matching} of {vulnCoverage.mappings_enabled} enabled mappings match something installed ·
          {' '}{vulnCoverage.mapped_targets} product instances checked of {vulnCoverage.software_rows} software rows ·
          {' '}{vulnCoverage.unmapped_library_packages} unmapped library packages (not listed).
          Zero CVEs for a mapped product means NVD named none for that version — not proof of clean.
        </p>
        {vulnCoverage.top_unmapped.length > 0 && <div className="table-wrap"><table>
          <thead><tr><th>Top unmapped package</th><th>Source</th><th className="num">Hosts</th><th className="num">Rows</th></tr></thead>
          <tbody>{vulnCoverage.top_unmapped.slice(0, 15).map(u => (
            <tr key={`${u.source}-${u.package_id}`}>
              <td className="mono">{u.package_id}</td>
              <td><span className="badge dim">{u.source}</span></td>
              <td className="num">{u.hosts}</td><td className="num">{u.rows}</td>
            </tr>))}</tbody>
        </table></div>}
      </>}
    </>}

    {tab === 'history' && <>
      <h2>Change history</h2>
      <p className="muted">
        One row per change between two reports: a package or patch added, removed or with a different version.
        A host that reported the same inventory twice has no new rows. Newest first: one host shows up to 200 rows,
        all hosts up to 500. "Download CSV" gives the same rows for the dates and filters above.
      </p>
      {hosts.length === 0 && !fleet
        ? <div className="panel"><p>No hosts yet. Enroll one (Tokens tab) and its events appear here after its second report.</p></div>
        : <>
          <div className="toolbar">
            <select aria-label="Scope" value={historyScope} onChange={e => setHistoryScope(e.target.value as 'host' | 'fleet')}>
              <option value="host">One host</option>
              <option value="fleet">All hosts</option>
            </select>
            {fleet
              ? <>
                <label className="muted">From <input type="date" value={historyFrom} onChange={e => setHistoryFrom(e.target.value)} /></label>
                <label className="muted">To <input type="date" value={historyTo} onChange={e => setHistoryTo(e.target.value)} /></label>
                <select aria-label="Change" value={historyChange} onChange={e => setHistoryChange(e.target.value)}>
                  <option value="">Any change</option>
                  <option value="added">Added</option>
                  <option value="removed">Removed</option>
                  <option value="version_changed">Changed version</option>
                </select>
                <input aria-label="Package or patch" value={historyName} placeholder="Package or patch contains…"
                  onChange={e => setHistoryName(e.target.value)} />
              </>
              : <select aria-label="Host" value={historyTarget} onChange={e => setHistoryHost(e.target.value)}>
                {hosts.map(h => <option key={h.hostname} value={h.hostname}>{h.hostname}</option>)}
              </select>}
            <button className="btn primary" onClick={() => loadHistory()}>Refresh</button>
            {fleet && <a className="btn" href={`/api/v1/events.csv?${fleetParams}`}>Download CSV</a>}
            {history && history.length > 0 && <span className="muted">
              {history.length} event(s){fleet && history.length === 500 ? ' (first 500)' : ''}
            </span>}
          </div>
          {historyErr ? <p className="error">{historyErr}</p>
            : history === null ? <p className="muted">Loading…</p>
            : history.length === 0 ? <div className="panel"><p>No change events {fleet ? 'in this range' : 'for this host yet'}.</p></div>
            : <div className="table-wrap"><table>
              <thead><tr>{fleet && <th>Host</th>}<th>When</th><th>Change</th><th>Kind</th><th>Package / patch</th><th>From</th><th>To</th><th>Source</th></tr></thead>
              <tbody>{history.map(e => (
                <tr key={`${e.at}-${e.hostname ?? ''}-${e.kind}-${e.id}-${e.source}`}>
                  {fleet && <td>{e.hostname}</td>}
                  <td className="mono">{e.at}</td>
                  <td><span className={changeBadge(e.event)}>{changeLabel(e.event)}</span></td>
                  <td><span className="badge dim">{e.kind}</span></td>
                  <td>{e.id}</td>
                  <td className="mono">{e.from_version || '—'}</td>
                  <td className="mono">{e.to_version || '—'}</td>
                  <td><span className="badge dim">{e.source}</span></td>
                </tr>))}</tbody>
            </table></div>}
        </>}
    </>}

    {tab === 'audit' && <>
      <h2>Audit log</h2>
      <p className="muted">Every login, token action, enrollment and report is logged with actor, time and source IP. Note: v1 has one shared break-glass admin, so audit shows the account, not which person used it.</p>
      <div className="table-wrap"><table>
        <thead><tr><th>When</th><th>Actor</th><th>Action</th><th>Detail</th><th>IP</th></tr></thead>
        <tbody>{audit.map((a, i) => (
          <tr key={i}><td className="mono">{a.at}</td><td>{a.actor}</td>
          <td><span className="badge dim">{a.action}</span></td><td>{a.detail}</td><td className="mono">{a.source_ip}</td></tr>))}</tbody>
      </table></div>
    </>}
  </main>
}
