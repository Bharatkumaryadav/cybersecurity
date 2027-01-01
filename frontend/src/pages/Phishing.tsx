import { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { api, type Alert } from '../api'
import { Card, Empty, Meter, Problem } from '../ui'

interface Result { probability: number; verdict: string; signals: { name: string; weight: number }[]; links: { url: string; signals: string[] }[] }
const SAMPLES = {
  'Scam example': 'Dear customer,\n\nWe noticed unusual activity. Your account will be suspended within 24 hours.\nPlease verify your password here: http://paypa1-secure.xyz/login',
  'Normal example': "Hi Sam,\n\nThe notes from today's meeting are here: https://docs.google.com/document/d/abc\n\nSee you Friday.",
}

export default function Phishing() {
  const [text, setText] = useState('')
  const [r, setR] = useState<Result | null>(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const go = useNavigate()
  const run = async <T,>(path: string, then: (x: T) => void) => {
    setBusy(true); setError('')
    try { then(await api<T>(path, 'POST', { text })) } catch (e) { setError((e as Error).message) }
    setBusy(false)
  }
  const change = (t: string) => { setText(t); setR(null) }
  const color = !r ? '' : r.verdict === 'Phishing' ? '#f05252' : r.verdict === 'Suspicious' ? '#eab308' : '#10b981'
  return (
    <>
      <div className="title-row"><h1>Phishing detection</h1><p className="sub">Links are read as text. They are never opened.</p></div>
      <div className="two">
        <Card title="Check a message" action={<div className="suggest">{Object.entries(SAMPLES).map(([k, v]) => <button key={k} onClick={() => change(v)}>{k}</button>)}</div>}>
          <form onSubmit={(e) => { e.preventDefault(); run<Result>('/phishing/analyze', setR) }}>
            <textarea rows={12} value={text} maxLength={20000} onChange={(e) => change(e.target.value)} aria-label="Message or link" placeholder="Paste an email, text message or link" />
            <button className="btn primary" disabled={busy || text.trim().length < 3}>{busy ? 'Checking…' : 'Check message'}</button>
          </form>
          <Problem text={error} />
        </Card>
        <Card title="Result">
          {!r ? <Empty>Paste a message and check it to see the verdict.</Empty> : <>
            <p className="big">{r.verdict}<small> {Math.round(r.probability * 100)}% likely to be phishing</small></p>
            <Meter value={r.probability} max={1} color={color} />
            <h3>Warning signs</h3>
            {r.signals.length ? <ul>{r.signals.map((s) => <li key={s.name}>{s.name}</li>)}</ul> : <p className="sub">None found. Still check the sender before replying.</p>}
            {r.links.length > 0 && <><h3>Links</h3><ul>{r.links.map((l) => <li key={l.url}><code>{l.url}</code><br /><small>{l.signals.join('. ') || 'Nothing unusual'}</small></li>)}</ul></>}
            {r.verdict !== 'Looks safe' && <button className="btn primary" disabled={busy} onClick={() => run<Alert>('/phishing/alert', (a) => go('/alerts/' + a.id))}>Raise an alert</button>}
          </>}
        </Card>
      </div>
    </>
  )
}
