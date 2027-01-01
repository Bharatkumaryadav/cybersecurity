import { Download, Printer } from 'lucide-react'
import { useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { ago, api, clock, useApi, type Report } from '../api'
import { Badge, Card, Empty, Loading, Problem } from '../ui'

export default function Reports() {
  const { id } = useParams()
  const go = useNavigate()
  const { data, error, reload } = useApi<Report[]>('/reports', 10000)
  const [problem, setProblem] = useState('')
  const [busy, setBusy] = useState(false)
  const create = async () => {
    setBusy(true); setProblem('')
    try { const r = await api<Report>('/reports', 'POST', {}); await reload(); go('/reports/' + r.id) } catch (e) { setProblem((e as Error).message) }
    setBusy(false)
  }
  const open = id ?? data?.[0]?.id
  return (
    <>
      <div className="title-row"><h1>Incident reports</h1><button className="btn primary" onClick={create} disabled={busy}>{busy ? 'Writing…' : 'New 24-hour summary'}</button></div>
      <Problem text={problem || error} />
      <div className="reports">
        <Card title="All reports" className="list">{!data ? <Loading /> : !data.length ? <Empty>No reports yet. Critical alerts create one automatically.</Empty> :
          <div className="inc-list">{data.map((r) => <Link key={r.id} to={`/reports/${r.id}`} className={r.id === Number(open) ? 'sel' : ''}><span><b>{r.title}</b><small>{r.author} • {ago(r.created)}</small></span>{r.severity && <Badge s={r.severity} />}</Link>)}</div>}</Card>
        {open && <View key={open} id={Number(open)} />}
      </div>
    </>
  )
}

function View({ id }: { id: number }) {
  const { data: r, error } = useApi<Report>('/reports/' + id)
  const [problem, setProblem] = useState('')
  const download = async () => {
    try {
      const url = URL.createObjectURL(new Blob([await api<string>(`/reports/${id}/markdown`)], { type: 'text/markdown' }))
      Object.assign(document.createElement('a'), { href: url, download: `cybersentinel-report-${id}.md` }).click()
      setTimeout(() => URL.revokeObjectURL(url), 1000)
    } catch (e) { setProblem((e as Error).message) }
  }
  if (!r) return <Card>{error ? <Problem text={error} /> : <Loading />}</Card>
  return (
    <Card className="report" title={r.title} action={<div className="btns"><button className="btn small" onClick={download}><Download />Download</button><button className="btn small" onClick={() => print()}><Printer />Print or PDF</button></div>}>
      <Problem text={problem} />
      <p className="sub">{r.kind} report #{r.id}, {r.author}, {clock(r.created)}{r.alert_id && <>, <Link to={`/alerts/${r.alert_id}`}>open alert #{r.alert_id}</Link></>}</p>
      {r.body.map((s) => <section key={s.heading}><h3>{s.heading}</h3>
        {s.text && <p>{s.text}</p>}
        {s.rows && <dl className="details">{s.rows.map(([k, v]) => <div key={k}><dt>{k}</dt><dd>{v}</dd></div>)}</dl>}
        {s.items && <ul>{s.items.map((i) => <li key={i}>{i}</li>)}</ul>}</section>)}
    </Card>
  )
}
