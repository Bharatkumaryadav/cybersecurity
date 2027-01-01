import { Fragment } from 'react'
import { Link } from 'react-router-dom'
import { hourLabel, num, useApi } from '../api'
import { Area, Card, Empty, heat, Loading, Problem } from '../ui'

interface Kind { threat: string; mitre: string; tactic: string; what: string; alerts: number; events: number; hourly: number[] }
interface Data { kinds: Kind[]; assets: string[]; matrix: { threat: string; asset: string; n: number }[]; paths: { source: string; threat: string; asset: string; n: number }[] }

export default function Patterns() {
  const { data, error } = useApi<Data>('/patterns', 10000)
  if (!data) return error ? <Problem text={error} /> : <Loading />
  const top = Math.max(1, ...data.kinds.flatMap((k) => k.hourly))
  const peak = Math.max(1, ...data.matrix.map((m) => m.n))
  const cell = new Map(data.matrix.map((m) => [m.threat + '|' + m.asset, m.n]))
  return (
    <>
      <div className="title-row"><h1>Attack patterns</h1><p className="sub">Last 24 hours, mapped to MITRE ATT&CK techniques</p></div>
      <div className="multiples">
        {data.kinds.map((k) => (
          <Card key={k.threat} tilt title={<Link to={'/alerts?q=' + encodeURIComponent(k.threat)}>{k.threat}</Link>} action={<span className="tag">{k.mitre === '-' ? 'No technique' : k.mitre}</span>}>
            <p className="big">{num(k.alerts)}<small> alerts, {num(k.events)} events</small></p>
            <Area data={k.hourly} max={top} label={hourLabel} name={`${k.threat} alerts per hour`} color="#338ced" height={100} />
            <p className="sub">{k.what}</p>
          </Card>))}
      </div>
      <div className="two wide-left">
        <Card title="What is being attacked" action={<span className="scale">0<i />{peak}</span>}>
          {data.assets.length ? <div className="table-wrap"><div className="matrix" style={{ gridTemplateColumns: `120px repeat(${data.assets.length}, minmax(50px, 1fr))` }}>
            <span />{data.assets.map((a) => <b key={a}>{a}</b>)}
            {data.kinds.map((k) => <Fragment key={k.threat}><span>{k.threat}</span>
              {data.assets.map((a) => { const n = cell.get(k.threat + '|' + a) ?? 0; return <i key={a} style={{ background: heat(n, peak), color: n / peak > 0.55 ? '#0b1220' : '#e5e7eb' }} data-tip={`${k.threat} on ${a}: ${n}`}>{n || ''}</i> })}</Fragment>)}
          </div></div> : <Empty>No attacks in the last 24 hours.</Empty>}
        </Card>
        <Card title="Most common attack paths">
          {data.paths.length ? <ol className="paths">{data.paths.map((p) => <li key={p.source + p.threat + p.asset}><span className="clip">{p.source}</span><b>{p.threat}</b><span>{p.asset}</span><em>{p.n}×</em></li>)}</ol> : <Empty>No attacks recorded yet.</Empty>}
        </Card>
      </div>
    </>
  )
}
