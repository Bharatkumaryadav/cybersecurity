import { useState } from 'react'
import { api, ago, clock, num, useApi, type Learning, type User } from '../api'
import { Card, Loading, Meter, Problem } from '../ui'

interface Data {
  users: (User & { active: boolean; waiting: boolean; asked_reset: boolean })[]; mail: boolean; settings: { threshold: number; simulate: boolean; auto_report: boolean }; learning: Learning
  audit: { _id: string; at: number; who: string; action: string }[]
  model: { source: string; trained_at: number; test_rows: number; accuracy: number; detection_rate: number; false_positive_rate: number
    real_rows: number; real_false_alarms: number | null
    classes: { name: string; precision: number; recall: number; rows: number }[]; importance: { feature: string; value: number }[] }
}
const pct = (v: number, d = 1) => `${(v * 100).toFixed(d)}%`

export default function Admin({ me }: { me: User }) {
  const { data, error, reload } = useApi<Data>('/admin', 10000)
  const [problem, setProblem] = useState('')
  const [threshold, setThreshold] = useState<number | null>(null)
  const [temp, setTemp] = useState<{ name: string; password: string } | null>(null)
  const [busy, setBusy] = useState(false)
  const [mailNote, setMailNote] = useState('')
  const testMail = async () => { setMailNote('Sending…'); try { setMailNote(`Sent to ${(await api('/admin/test-mail', 'POST')).to}. Look in spam too.`) } catch (e) { setMailNote((e as Error).message) } }
  if (!data) return error ? <Problem text={error} /> : <Loading />
  const { model: m, settings: s } = data
  const act = async (path: string, method: string, body: unknown) => {
    try { await api('/admin' + path, method, body); setProblem(''); await reload(); return true } catch (e) { setProblem((e as Error).message) }
  }
  const reset = async (u: User) => {
    if (!confirm(`Reset the password of ${u.name}? They will be signed out.`)) return
    try { setTemp({ name: u.name, password: (await api(`/admin/users/${u.email}/reset`, 'POST')).temporary }); setProblem('') } catch (e) { setProblem((e as Error).message) }
  }
  const learn = async () => { setBusy(true); await act('/learn', 'POST', {}); setBusy(false) }
  const t = threshold ?? s.threshold
  return (
    <>
      <div className="title-row"><h1>Admin dashboard</h1><p className="sub">Model trained {ago(m.trained_at)}</p></div>
      <Problem text={problem || error} />
      <div className="stats">
        <div><small>Example attacks caught</small><b>{pct(m.detection_rate)}</b></div>
        <div><small>False alarms on examples</small><b>{pct(m.false_positive_rate, 2)}</b></div>
        <div><small>False alarms on your real traffic</small><b>{m.real_false_alarms === null ? 'Still learning' : pct(m.real_false_alarms, 2)}</b></div>
        <div><small>Real flows seen</small><b>{num(data.learning.rows)}</b></div>
      </div>
      <p className="notice">The first two scores come from {m.source === 'generated' ? 'generated attack examples' : 'your CSV'}, because real attacks are rare. Expect them to be lower against a real attacker. {m.real_rows ? `Normal behaviour was learned from ${num(m.real_rows)} of your own flows.` : 'Normal behaviour will be learned from your own traffic.'}</p>
      <div className="two">
        <Card title="Detection settings">
          <label className="range">Alert when the model is at least <b>{Math.round(t * 100)}%</b> sure
            <input type="range" min={0.3} max={0.95} step={0.05} value={t} onChange={(e) => setThreshold(+e.target.value)} /></label>
          <p className="sub">Lower catches more attacks. Higher raises fewer false alarms.</p>
          {t !== s.threshold && <button className="btn primary" onClick={async () => { if (await act('/settings', 'PUT', { threshold: t })) setThreshold(null) }}>Save sensitivity</button>}
          <label className="check"><input type="checkbox" checked={s.simulate} onChange={(e) => act('/settings', 'PUT', { simulate: e.target.checked })} />Show demo attacks</label>
          <p className="sub">Adds pretend attacks, always labelled Demo. Turning it off hides them. <button className="linky" onClick={() => confirm('Delete all demo alerts and reports?') && act('/demo', 'DELETE', undefined)}>Delete demo alerts</button></p>
          <label className="check"><input type="checkbox" checked={s.auto_report} onChange={(e) => act('/settings', 'PUT', { auto_report: e.target.checked })} />Write a report for every critical alert</label>
        </Card>
        <Card title="What the model pays attention to" action={<button className="btn small" disabled={busy} onClick={learn}>{busy ? 'Learning…' : 'Learn from recent traffic'}</button>}>
          <ul className="reasons">{m.importance.slice(0, 6).map((i) => <li key={i.feature}><span>{i.feature.replaceAll('_', ' ')}</span><small>{pct(i.value, 0)}</small><Meter value={i.value} max={m.importance[0].value} color="#338ced" /></li>)}</ul>
        </Card>
        <Card title="Accuracy by class"><div className="table-wrap"><table>
          <thead><tr><th>Class</th><th className="r">Precision</th><th className="r">Recall</th><th className="r">Test rows</th></tr></thead>
          <tbody>{m.classes.map((c) => <tr key={c.name}><td>{c.name}</td><td className="r">{pct(c.precision)}</td><td className="r">{pct(c.recall)}</td><td className="r">{num(c.rows)}</td></tr>)}</tbody></table></div>
          <p className="sub">Precision: how often an alert of this type is right. Recall: how many of them were caught.</p>
        </Card>
        <Card title="Activity log"><div className="table-wrap short"><table><thead><tr><th>When</th><th>Who</th><th>What</th></tr></thead>
          <tbody>{data.audit.map((a) => <tr key={a._id}><td title={clock(a.at)}>{ago(a.at)}</td><td>{a.who}</td><td>{a.action}</td></tr>)}</tbody></table></div></Card>
      </div>
      <Card title="People">
        {temp && <div className="notice" role="status">Temporary password for {temp.name}, shown only once: <code className="block">{temp.password}</code>They must choose a new one when they sign in.</div>}
        <div className="table-wrap"><table><thead><tr><th>Name</th><th>Email</th><th>Role</th><th>Access</th></tr></thead>
          <tbody>{data.users.map((u) => <tr key={u.email}><td>{u.name}{u.waiting && <span className="tag">Waiting for approval</span>}{u.asked_reset && <span className="tag">Forgot password</span>}</td><td>{u.email}</td>
            <td><select aria-label={`Role of ${u.name}`} value={u.role} disabled={u.email === me.email} onChange={(e) => act('/users/' + u.email, 'PATCH', { role: e.target.value })}><option value="analyst">Analyst</option><option value="admin">Admin</option></select></td>
            <td>{u.email === me.email ? 'You' : <div className="btns"><button className={`btn small ${u.waiting ? 'primary' : ''}`} onClick={() => act('/users/' + u.email, 'PATCH', { active: !u.active })}>{u.active ? 'Turn off access' : u.waiting ? 'Approve' : 'Restore access'}</button><button className={`btn small ${u.asked_reset ? 'primary' : ''}`} onClick={() => reset(u)}>Reset password</button></div>}</td></tr>)}</tbody></table></div>
        <p className="sub">New people create their own account on the sign-up page and start as analysts. People who sign up from another computer wait here for your approval.</p>
        <p className="sub" role="status">{data.mail ? <>Forgotten passwords: people get a code by email. <button className="linky" onClick={testMail}>Send me a test email</button> {mailNote}</> : 'Forgotten passwords: requests show up here, because email is not set up in .env.'}</p>
      </Card>
    </>
  )
}
