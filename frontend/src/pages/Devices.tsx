import { Download } from 'lucide-react'
import { useState, type FormEvent } from 'react'
import { ago, api, useApi, type Device } from '../api'
import { Card, Loading, Problem } from '../ui'

interface Data { devices: Device[]; connection: { enabled: boolean; url?: string; fingerprint?: string; share: string | null; cloud?: boolean } }

export default function Devices() {
  const { data, error, reload } = useApi<Data>('/devices', 8000)
  const [problem, setProblem] = useState('')
  const [fresh, setFresh] = useState<{ name: string; key: string } | null>(null)
  if (!data) return error ? <Problem text={error} /> : <Loading />
  const act = async <T,>(job: () => Promise<T>) => { try { const r = await job(); setProblem(''); reload(); return r } catch (e) { setProblem((e as Error).message) } }
  const add = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault()
    const form = e.currentTarget
    const r = await act(() => api<{ name: string; key: string }>('/devices', 'POST', Object.fromEntries(new FormData(form))))
    if (r) { setFresh(r); form.reset() }
  }
  const download = () => act(async () => {
    const url = URL.createObjectURL(new Blob([await api<string>('/devices/agent')], { type: 'text/x-python' }))
    Object.assign(document.createElement('a'), { href: url, download: 'cybersentinel_agent.py' }).click()
    setTimeout(() => URL.revokeObjectURL(url), 1000)
  })
  const c = data.connection
  return (
    <>
      <div className="title-row"><h1>Computers</h1><p className="sub">{c.cloud ? 'CyberSentinel runs in the cloud, so every computer you want to watch needs a small program.' : 'This computer is always watched. Others need a small program.'}</p></div>
      <Problem text={problem || error} />
      <Card title="Watched computers">
        <div className="table-wrap"><table><thead><tr><th>Name</th><th>System</th><th>Status</th><th>Last report</th><th /></tr></thead>
          <tbody>{data.devices.map((d) => <tr key={d.id}><td>{d.name}{d.kind === 'local' && <span className="tag">This computer</span>}</td><td>{d.platform === 'Darwin' ? 'macOS' : d.platform || '–'}</td><td><span className={`dot inline ${d.online ? 'on' : ''}`} />{d.online ? 'Online' : d.last_seen ? 'Offline' : 'Waiting for first report'}</td><td>{d.last_seen ? ago(d.last_seen) : '–'}</td>
            <td className="r">{d.kind === 'agent' && <button className="btn small" onClick={() => confirm(`Stop watching ${d.name}? Its key will stop working.`) && act(() => api('/devices/' + d.id, 'DELETE'))}>Remove</button>}</td></tr>)}</tbody></table></div>
      </Card>
      <Card title="Let people open the dashboard on their own computer">
        {c.cloud ? <div className="stack"><p>Anyone you invite can open:</p><code className="block">{c.share}</code><p className="sub">They sign up with their own name and email, and see nothing until you approve them on the Admin page.</p></div>
          : c.share ? <div className="stack"><p>On a laptop or phone on the same Wi-Fi or network, open:</p><code className="block">{c.share}</code>
          <ol><li>The browser warns that the certificate is not known. That is expected, because this computer made it itself. Check the address, then choose to continue.</li><li>They sign up with their own name and email.</li><li>You approve them on the Admin page. After they sign in, their computer appears on the Network page.</li></ol></div>
          : <div className="stack"><p>This is off. To turn it on:</p><ol><li>Open <code>.env</code> in the project folder and set <code>CYBERSENTINEL_SHARE=1</code></li><li>Restart CyberSentinel</li><li>If your computer asks whether Python may accept incoming connections, choose Allow</li></ol><p className="sub">Only use this on a network you trust, such as home. New people cannot see anything until you approve them.</p></div>}
      </Card>
      <Card title="Watch another computer's traffic">
        {!c.enabled ? <div className="stack"><p>Other computers cannot connect yet. To allow it:</p>
          <ol><li>Open <code>.env</code> in the project folder and set <code>CYBERSENTINEL_LAN=1</code></li><li>Restart CyberSentinel</li><li>If your computer asks whether Python may accept incoming connections, choose Allow</li></ol>
          <p className="sub">This opens one encrypted port for reports only, not for the dashboard.</p></div> : <>
          <form className="add one" onSubmit={add}><label>Name<input name="name" maxLength={40} required placeholder="Living room PC" /></label><button className="btn primary">Create key</button></form>
          {fresh && <div className="stack steps">
            <h3>Connect {fresh.name}</h3>
            <ol>
              <li>Get the program and copy it to that computer. <button className="btn small" onClick={download}><Download />Download program</button></li>
              <li>Python 3.9 or newer is needed there. In a terminal, run:<code className="block">python3 cybersentinel_agent.py --server {c.url}{c.cloud ? ' --every 30' : ` --fingerprint ${c.fingerprint}`}</code></li>
              <li>When it asks for the device key, paste this. It is shown only once:<code className="block">{fresh.key}</code></li>
            </ol></div>}</>}
      </Card>
    </>
  )
}
