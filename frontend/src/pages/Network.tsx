import { useEffect } from 'react'
import { useNavigate } from 'react-router-dom'
import { bytes, num, useApi, type Device, type Flow, type Learning, type Talk } from '../api'
import { useLive } from '../live'
import LiveMap from '../three/LiveMap'
import Topology, { type Asset } from '../three/Topology'
import { Card, Empty, Loading, Problem } from '../ui'

interface Computer { checks: { name: string; ok: boolean | null; state: string; advice: string }[]; ports: { port: number; app: string }[] | null }
interface Data { simulate: boolean; devices: Device[]; links: Talk[]; peers: number; assets: Asset[]; flows: Flow[]; learning: Learning }

export default function Network() {
  const { data, error, reload } = useApi<Data>('/network', 6000)
  const { data: pc } = useApi<Computer>('/computer', 60000)
  const live = useLive()
  useEffect(() => { if (live.people) reload() }, [live.people])
  const go = useNavigate()
  if (!data) return error ? <Problem text={error} /> : <Loading />
  const seen = new Set(live.flows.map((f) => f.ts))
  const flows = [...live.flows, ...data.flows.slice().reverse().filter((f) => !seen.has(f.ts))].filter((f) => data.simulate || !f.simulated)
  const speed = live.speed.at(-1)
  return (
    <>
      <div className="title-row"><h1>Network monitoring</h1><p className="sub">Real connections from the watched computers. Only addresses, apps and amounts are read, never the contents.</p></div>
      <div className="stats">
        <div><small>Computers online</small><b>{data.devices.filter((d) => d.online).length} of {data.devices.length}</b></div>
        <div><small>Addresses contacted, last 5 min</small><b>{num(data.peers)}</b></div>
        <div><small>Computer speed</small><b>{speed ? `↓ ${bytes(speed.down)}/s  ↑ ${bytes(speed.up)}/s` : '–'}</b></div>
        <div><small>Learning what is normal</small><b>{data.learning.learned ? 'Done' : `${Math.min(99, Math.floor((data.learning.rows / data.learning.needed) * 100))}%`}</b></div>
      </div>
      <Card title="Live connections" className="map" action={<div className="legend"><span><i style={{ background: '#10b981' }} />Watched computer</span><span><i style={{ background: '#a78bfa' }} />Only has the dashboard open</span><span><i style={{ background: '#60a5fa' }} />Normal</span><span><i style={{ background: '#ff5a3c' }} />Suspicious</span></div>}>
        <LiveMap devices={data.devices} links={data.links} batch={live.batch} pick={(ip) => go('/alerts?q=' + ip)} />
        <p className="sub">The busiest addresses of the last 5 minutes, named by app. Drag to rotate, point at one for details.</p>
      </Card>
      <Card title="Connected computers">
        <div className="table-wrap"><table><thead><tr><th>Computer</th><th>Who is using it</th><th>System</th><th>Address</th><th>Status</th><th>Traffic</th></tr></thead>
          <tbody>{data.devices.map((d) => <tr key={d.id}>
            <td>{d.name}{d.kind === 'local' && <span className="tag">Runs CyberSentinel</span>}</td>
            <td>{d.people?.length ? d.people.map((p) => p.name + (p.you ? ' (you)' : '')).join(', ') : '–'}</td>
            <td>{d.platform === 'Darwin' ? 'macOS' : d.platform || '–'}</td><td className="mono">{d.ip || '–'}</td>
            <td><span className={`dot inline ${d.online ? 'on' : ''}`} />{d.online ? 'Connected' : 'Offline'}</td><td>{d.kind === 'visitor' ? 'Not watched' : 'Watched'}</td></tr>)}</tbody></table></div>
        {data.devices.some((d) => d.kind === 'visitor') && <p className="sub">"Not watched" means the person only has the dashboard open. To see that computer's connections, an admin can add it on the Computers page.</p>}
      </Card>
      {pc && <Card title="Computer security check" action={<span className="sub">The computer running CyberSentinel</span>}>
        <div className="checks">{pc.checks.map((c) => <div key={c.name}><small>{c.name}</small><b className={c.ok === null ? '' : c.ok ? 'green' : 'red'}>{c.state}</b>{c.advice && <p className="sub">{c.advice}</p>}</div>)}</div>
        {pc.ports && <><h3>Apps other devices on your network can reach</h3>
          {pc.ports.length ? <p className="ports">{pc.ports.map((p) => <span className="tag" key={p.port}>{p.app || 'Unknown app'}, port {p.port}</span>)}</p> : <p className="sub">None found.</p>}
          <p className="sub">Only apps running under your own account are listed. Close any you do not recognise or need.</p></>}
      </Card>}
      {data.simulate && (
        <Card title="Demo company network" className="map" action={<span className="tag">Demo attacks are on</span>}>
          <Topology assets={data.assets} batch={live.batch} pick={(n) => go('/alerts?status=Active&severity=Critical&q=' + encodeURIComponent(n))} />
        </Card>)}
      <Card title="Latest flows">
        <div className="table-wrap short"><table>
          <thead><tr><th>Time</th><th>Computer</th><th>App</th><th>Direction</th><th>Remote address</th><th className="r">Data, 1 min</th><th>Verdict</th></tr></thead>
          <tbody>{flows.slice(0, 60).map((f, i) => (
            <tr key={`${f.ts}-${i}`} className={f.verdict === 'Benign' ? '' : 'bad'}>
              <td>{new Date(f.ts * 1000).toLocaleTimeString()}</td><td>{f.asset}</td><td>{f.simulated ? <span className="tag">Demo</span> : f.process || '–'}</td><td>{f.inbound ? 'Incoming' : 'Outgoing'}</td>
              <td className="mono">{f.remote_ip} port {f.port}</td><td className="r">{f.bytes === null ? '–' : bytes(f.bytes)}</td><td>{f.verdict === 'Benign' ? 'Normal' : <b>{f.verdict}</b>}</td>
            </tr>))}</tbody>
        </table>{!flows.length && <Empty>Waiting for the first connections. This takes about 10 seconds.</Empty>}</div>
      </Card>
    </>
  )
}
