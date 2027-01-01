import { X } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { Link, useNavigate, useParams, useSearchParams } from 'react-router-dom'
import { ago, api, clock, num, SEVERITIES, STATUSES, useApi, type Alert, type Report, type User } from '../api'
import { Badge, Card, Empty, Loading, Meter, Problem, riskColor } from '../ui'
import { Chat } from './Assistant'

export default function Alerts({ user }: { user: User }) {
  const { id } = useParams()
  const [params, setParams] = useSearchParams()
  const go = useNavigate()
  const get = (k: string) => params.get(k) ?? ''
  const set = (k: string, v: string) => setParams((p) => { v ? p.set(k, v) : p.delete(k); return p }, { replace: true })
  const query = new URLSearchParams({ severity: get('severity'), status: get('status'), q: get('q') }).toString()
  const { data, error, reload } = useApi<{ total: number; alerts: Alert[] }>('/alerts?' + query, 5000)
  return (
    <>
      <div className="title-row"><h1>Security alerts</h1>
        <div className="sev-pills">
          <button className={get('severity') ? '' : 'on'} onClick={() => set('severity', '')}>All</button>
          {SEVERITIES.map((s) => <button key={s} className={get('severity') === s ? 'on' : ''} onClick={() => set('severity', s)}>{s}</button>)}
        </div>
      </div>
      <div className="filters">
        <label>Status<select value={get('status')} onChange={(e) => set('status', e.target.value)}><option value="">Any</option><option value="Active">Active (open or investigating)</option>{STATUSES.map((s) => <option key={s}>{s}</option>)}</select></label>
        <label>Search<input value={get('q')} onChange={(e) => set('q', e.target.value)} placeholder="IP, attack, computer, app or #id" /></label>
        {data && <p className="sub">{num(data.total)} matching{data.total > data.alerts.length ? `, showing the latest ${data.alerts.length}` : ''}</p>}
      </div>
      <Problem text={error} />
      <Card>
        {!data ? <Loading /> : !data.alerts.length ? <Empty>No alerts here. That is good news unless you expected some.</Empty> : (
          <div className="table-wrap"><table className="click">
            <thead><tr><th>Severity</th><th>Threat</th><th>Computer</th><th>Remote address</th><th className="r">Risk</th><th className="r">Events</th><th>Status</th><th>Assigned</th><th>Last seen</th></tr></thead>
            <tbody>{data.alerts.map((a) => (
              <tr key={a.id} onClick={() => go(`/alerts/${a.id}?${params}`)} className={String(a.id) === id ? 'sel' : ''}>
                <td><Badge s={a.severity} /></td><td><Link to={`/alerts/${a.id}?${params}`} onClick={(e) => e.stopPropagation()}><b>{a.threat}</b></Link>{a.simulated && <span className="tag">Demo</span>}</td><td>{a.asset}</td>
                <td className="mono">{a.remote_ip || '–'}</td><td className="r">{a.score}</td><td className="r">{a.count}</td><td>{a.status}</td><td>{a.assignee ?? '–'}</td><td>{ago(a.last_seen)}</td>
              </tr>))}</tbody>
          </table></div>)}
      </Card>
      {id && <Detail key={id} id={id} user={user} close={() => go(`/alerts?${params}`)} changed={reload} />}
    </>
  )
}

function Detail({ id, user, close, changed }: { id: string; user: User; close: () => void; changed: () => void }) {
  const { data: a, error, reload } = useApi<Alert>('/alerts/' + id, 5000)
  const [note, setNote] = useState<string | null>(null)
  const [problem, setProblem] = useState('')
  const box = useRef<HTMLDialogElement>(null)
  const go = useNavigate()
  useEffect(() => { box.current!.showModal() }, [])
  const act = async (path: string, method: string, body?: unknown) => {
    setProblem('')
    try { const r = await api(path, method, body); await reload(); changed(); return r } catch (e) { setProblem((e as Error).message) }
  }
  return (
    <dialog ref={box} className="drawer" onClose={close} onClick={(e) => e.target === box.current && box.current!.close()} aria-label={`Alert ${id}`}>
      <div className="drawer-in">
        <button className="icon-btn close" onClick={() => box.current!.close()} aria-label="Close"><X /></button>
        {!a ? error ? <Problem text={error} /> : <Loading /> : <>
          <p className="sub">Alert #{a.id}{a.simulated ? ', demo' : ', real traffic'}</p>
          <h1>{a.threat} <Badge s={a.severity} /></h1>
          <p>{a.threat_info!.what}</p>
          <div className="btns">
            <select aria-label="Status" value={a.status} onChange={(e) => act('/alerts/' + id, 'PATCH', { status: e.target.value })}>{STATUSES.map((s) => <option key={s}>{s}</option>)}</select>
            <button className="btn" onClick={() => act('/alerts/' + id, 'PATCH', { assign_to_me: a.assignee !== user.name })}>{a.assignee === user.name ? 'Release' : 'Assign to me'}</button>
            {a.remote_ip && <button className="btn" onClick={() => act(`/ips/${a.remote_ip}/block`, a.blocked ? 'DELETE' : 'POST')}>{a.blocked ? 'Remove from blocklist' : 'Add to blocklist'}</button>}
            <button className="btn primary" onClick={async () => { const r: Report | undefined = await act('/reports', 'POST', { alert_id: a.id }); if (r) go('/reports/' + r.id) }}>Create report</button>
          </div>
          <Problem text={problem || error} />
          <h2>Risk score {a.score}/100</h2>
          <Meter value={a.score} color={riskColor(a.score)} />
          <h2>Why it was flagged</h2>
          {a.reasons.length ? <ul className="reasons">{a.reasons.map((r) => (
            <li key={r.label}><span>{r.label}</span>{r.value !== undefined && <small><b>{num(r.value)}</b> normal is about {num(r.normal!)}</small>}<Meter value={r.weight} max={1} color="#f97316" /></li>))}</ul> : <p className="sub">No single measurement stood out.</p>}
          <h2>Details</h2>
          <dl className="details">
            {([['Computer', a.asset], ['Remote address', a.remote_ip], ['Direction', a.remote_ip && `${a.inbound ? 'Incoming' : 'Outgoing'}, port ${a.port}`], ['App', a.process], ['Origin', a.city && `${a.city} (made up)`], ['Model confidence', `${Math.round(a.confidence * 100)}%`], ['Matching events', num(a.count)],
              ['MITRE ATT&CK', `${a.threat_info!.mitre} ${a.threat_info!.tactic}`], ['First seen', clock(a.created)], ['Last seen', clock(a.last_seen)], ['Assigned to', a.assignee ?? 'Nobody']] as [string, string][]).filter(([, v]) => v).map(([k, v]) => <div key={k}><dt>{k}</dt><dd>{v}</dd></div>)}
          </dl>
          <h2>What to do</h2>
          <ol>{a.threat_info!.steps.map((s) => <li key={s}>{s}</li>)}</ol>
          <h2>Notes</h2>
          <textarea aria-label="Notes" rows={3} maxLength={4000} value={note ?? a.note} onChange={(e) => setNote(e.target.value)} placeholder="What did you find?" />
          {note !== null && note !== a.note && <button className="btn" onClick={async () => { if (await act('/alerts/' + id, 'PATCH', { note })) setNote(null) }}>Save note</button>}
          <h2>Ask the assistant</h2>
          <Chat alertId={a.id} suggestions={['Explain this alert', 'What should I do next?', 'Could this be a false positive?']} />
        </>}
      </div>
    </dialog>
  )
}
