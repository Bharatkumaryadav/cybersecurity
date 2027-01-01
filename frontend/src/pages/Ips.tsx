import { useState } from 'react'
import { Link } from 'react-router-dom'
import { ago, api, num, useApi } from '../api'
import { Card, Empty, Loading, Meter, Problem, riskColor } from '../ui'

interface Ip { ip: string; risk: number; alerts: number; events: number; threats: string[]; last_seen: number; city: string | null; process: string; assets: string[]; blocked: boolean }

export default function Ips() {
  const { data, error, reload } = useApi<Ip[]>('/ips', 8000)
  const [problem, setProblem] = useState('')
  const toggle = async (i: Ip) => {
    try { await api(`/ips/${i.ip}/block`, i.blocked ? 'DELETE' : 'POST'); setProblem(''); reload() } catch (e) { setProblem((e as Error).message) }
  }
  return (
    <>
      <div className="title-row"><h1>Suspicious IP addresses</h1><p className="sub">Blocklisted addresses are marked and stop raising alerts. To really stop them, also block them in your router or firewall.</p></div>
      <Problem text={problem || error} />
      <Card>{!data ? <Loading /> : !data.length ? <Empty>No suspicious addresses. Any address behind an alert will show up here.</Empty> : (
        <div className="table-wrap"><table>
          <thead><tr><th>Address</th><th>Risk</th><th>Attack types</th><th>App</th><th>Computers</th><th className="r">Alerts</th><th className="r">Events</th><th>Last seen</th><th /></tr></thead>
          <tbody>{data.map((i) => (
            <tr key={i.ip}><td className="mono"><Link to={`/alerts?q=${i.ip}`}>{i.ip}</Link></td><td><div className="risk"><b>{i.risk}</b><Meter value={i.risk} color={riskColor(i.risk)} /></div></td>
              <td>{i.threats.join(', ')}</td><td>{i.process || (i.city ? 'Demo' : '–')}</td><td>{i.assets.join(', ')}</td><td className="r">{i.alerts}</td><td className="r">{num(i.events)}</td><td>{ago(i.last_seen)}</td>
              <td className="r"><button className={`btn small ${i.blocked ? '' : 'danger'}`} onClick={() => toggle(i)}>{i.blocked ? 'Remove' : 'Blocklist'}</button></td></tr>))}</tbody>
        </table></div>)}
      </Card>
    </>
  )
}
