import { ArrowRight, Ban, Bot, Brain, Bug, FileText, Fish, LayoutGrid, Radar, Radio, ShieldCheck, TriangleAlert, Trophy } from 'lucide-react'
import { useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { ago, bytes, hourLabel, num, SEVERITIES, useApi, type Alert, type Device, type Overview, type Talk, type User } from '../api'
import { useLive } from '../live'
import Globe from '../three/Globe'
import LiveMap from '../three/LiveMap'
import { Area, Badge, Card, Empty, heat, Loading, Meter, Problem } from '../ui'

export default function Dashboard({ user }: { user: User }) {
  const { data: o, error } = useApi<Overview>('/overview', 8000)
  const live = useLive()
  const go = useNavigate()
  const { data: net } = useApi<{ devices: Device[]; links: Talk[] }>(o && !o.simulate ? '/network' : null, 8000)
  if (!o) return error ? <Problem text={error} /> : <Loading />
  const first = live.ticks[0]?.ts ?? Infinity
  const ticks = [...o.ticks.filter((t) => t.ts < first), ...live.ticks].slice(-120)
  const lastSix = ticks.slice(-6)
  const onTime = ticks.length ? (100 * ticks.filter((t) => t.ms < 1000).length) / ticks.length : 100
  const peak = Math.max(1, ...o.hourly)
  const slowest = Math.max(1, ...lastSix.map((t) => t.ms))
  const minute = ticks.filter((t) => t.ts > (ticks.at(-1)?.ts ?? 0) - 60)
  const sum = (k: 'flows' | 'threats' | 'blocked') => minute.reduce((n, t) => n + t[k], 0)
  const speed = live.speed.at(-1)

  const engines = [
    [Brain, 'Traffic classifier', 'Names known attacks', 'Running', '/network', '#3b82f6'],
    [Radar, 'Anomaly detector', 'Spots unusual behaviour', o.simulate || o.learning.learned ? 'Running' : 'Learning', '/alerts?q=anomaly', '#f97316'],
    [Fish, 'Phishing scanner', 'Checks messages and links', 'Ready', '/phishing', '#ef4444'],
    [Ban, 'Address blocklist', 'Marks addresses you list', `${o.blocked_ips} listed`, '/ips', '#a855f7'],
    [Bug, 'Pattern analysis', 'Maps to MITRE ATT&CK', 'Running', '/patterns', '#22c55e'],
    [FileText, 'Auto reports', 'Writes up critical alerts', 'Ready', '/reports', '#eab308'],
    [Bot, 'AI assistant', 'Explains any alert', 'Ready', '/assistant', '#6366f1'],
    [Radio, 'Live feed', 'Updates as it happens', live.connected ? 'Connected' : 'Reconnecting', '/network', '#ec4899'],
  ] as const

  return (
    <>
      <div className="title-row">
        <h1>Security Operations Center</h1>
        <div className="sev-pills">
          <Link className="on" to="/alerts">All threats <b>{num(o.total)}</b></Link>
          {SEVERITIES.map((s) => <Link key={s} to={`/alerts?severity=${s}`}>{s} <b>{num(o.counts[s])}</b></Link>)}
          <Link className="round" to="/patterns" aria-label="Attack patterns" data-tip="Attack patterns"><LayoutGrid /></Link>
        </div>
      </div>
      <Problem text={error} />
      {!o.learning.learned && <p className="notice">Learning what is normal for your computers: {num(Math.min(o.learning.rows, o.learning.needed))} of {num(o.learning.needed)} flows seen. Until then, only near-certain attacks raise an alert.</p>}

      <div className="dash">
        <Card title="Threat detection" tilt className="k1">
          <p className="big red">{num(o.total)}</p><p className="sub">alerts in the last 24 hours</p>
          <Area data={o.hourly} label={hourLabel} name="Alerts per hour" color="#f05252" height={165} />
        </Card>

        <Card title="Security events" tilt className="k2">
          <p className="big blue">{num(o.events)}</p><p className="sub">suspicious events, by hour of alert</p>
          <div className="heat" role="img" aria-label={`Alerts for each of the last 24 hours, busiest hour ${peak}.`}>
            {o.hourly.map((v, i) => <i key={i} data-tip={`${hourLabel(i)}: ${v} alerts`} style={{ background: heat(v, peak) }} />)}
          </div>
        </Card>

        <Card title="Pipeline health" tilt className="k3 dark">
          <p className="big green">{onTime.toFixed(onTime === 100 ? 0 : 1)}%</p><p className="sub">of recent checks finished within 1 second</p>
          <div className="bars" role="img" aria-label={`Last checks took ${lastSix.map((t) => t.ms).join(', ')} milliseconds`}>
            {lastSix.map((t, i) => <span key={t.ts} data-tip={`${t.ms} ms for ${t.flows} flows`}><i style={{ height: `${Math.max(6, (t.ms / slowest) * 100)}%` }} /><small>{i === lastSix.length - 1 ? 'latest' : ''}</small></span>)}
          </div>
        </Card>

        <Incidents user={user} recent={o.recent} />

        <Card className="score">
          <div>
            <h2>Security score</h2>
            <p className="score-row"><span className="big">{o.score.value}<small>/1000</small></span><span className={`verdict ${o.score.label === 'Strong' ? 'green' : ''}`}>{o.score.label === 'Strong' ? <Trophy /> : <TriangleAlert />} {o.score.label}</span></p>
            <Meter value={o.score.value} max={1000} color={o.score.value >= 800 ? '#10b981' : o.score.value >= 600 ? '#eab308' : '#f05252'} />
          </div>
          <div className="actions">
            <h2>{o.actions.length ? `${o.actions.length} ways to raise it` : 'Nothing outstanding'}</h2>
            {o.actions.length ? o.actions.map((a) => <Link key={a.to} to={a.to}>{a.text}<b>+{a.gain}</b></Link>) : <p className="sub"><ShieldCheck /> All serious alerts are handled.</p>}
          </div>
        </Card>

        {o.simulate ? (
          <Card title="Attack origins" className="globe-card" action={<span className="sub">Demo attacks, made-up locations</span>}>
            <Globe origins={o.origins} recent={o.recent} />
            <div className="legend"><span><i style={{ background: '#34d399' }} />Your network</span><span><i style={{ background: '#f05252' }} />Critical</span><span><i style={{ background: '#fb923c' }} />High</span><span><i style={{ background: '#eab308' }} />Medium</span><span><i style={{ background: '#338ced' }} />Low</span></div>
          </Card>
        ) : (
          <Card title="Who your computers are talking to" className="globe-card" action={<Link to="/network" className="sub">Open network page</Link>}>
            {net ? <LiveMap devices={net.devices} links={net.links} batch={live.batch} pick={(ip) => go('/alerts?q=' + ip)} /> : <div className="stage" />}
          </Card>
        )}

        <Card title="Computer network speed" className="hot">
          <p className="big">{speed ? bytes(speed.down) : '–'}<small> per second down, {speed ? bytes(speed.up) : '–'} up</small></p>
          <Area data={live.speed.map((s) => s.down)} fmt={bytes} label={(i) => (i === live.speed.length - 1 ? 'now' : `${live.speed.length - 1 - i}s ago`)} name="Download speed in bytes per second" color="#fff" height={190} />
          <dl className="facts">
            <div><dt>Flows, last minute</dt><dd>{num(sum('flows'))}</dd></div>
            <div><dt>Threats</dt><dd>{num(sum('threats'))}</dd></div>
            <div><dt>Blocklisted</dt><dd>{num(sum('blocked'))}</dd></div>
          </dl>
        </Card>

        <Card title="Detection engines" className="engines">
          <div className="tools">
            {engines.map(([Icon, name, what, state, to, color]) => (
              <Link key={name} to={to}><span className="tool-icon" style={{ background: color }}><Icon /></span><b>{name}</b><small>{what}</small><em>{state}</em></Link>
            ))}
          </div>
        </Card>
      </div>
    </>
  )
}

function Incidents({ user, recent }: { user: User; recent: Alert[] }) {
  const [mine, setMine] = useState(false)
  const own = useApi<{ alerts: Alert[] }>(mine ? '/alerts?mine=true&status=Active&limit=6' : null, 8000)
  const list = mine ? own.data?.alerts : recent.slice(0, 6)
  return (
    <Card title="Recent incidents" className="incidents" action={
      <div className="seg"><button aria-pressed={!mine} onClick={() => setMine(false)}>Latest</button><button aria-pressed={mine} onClick={() => setMine(true)}>Mine</button></div>}>
      <div className="inc-list">
        {list?.map((a) => (
          <Link key={a.id} to={`/alerts/${a.id}`}><span><b>{a.threat}</b><small>{a.asset} • {ago(a.last_seen)}{a.simulated && ' • demo'}</small></span><Badge s={a.severity} /></Link>
        ))}
        {mine && <Problem text={own.error} />}
        {list?.length === 0 && <Empty>{mine ? `No active alerts are assigned to you, ${user.name}. Open one and choose Assign to me.` : 'No alerts. Real traffic looks normal so far.'}</Empty>}
      </div>
      <Link to="/alerts" className="more">View all incidents <ArrowRight /></Link>
    </Card>
  )
}
