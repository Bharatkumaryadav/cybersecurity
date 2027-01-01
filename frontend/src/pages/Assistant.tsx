import { Send } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { api } from '../api'
import { Card } from '../ui'

interface Msg { me?: boolean; text: string; failed?: boolean }

export function Chat({ alertId, suggestions }: { alertId?: number; suggestions: string[] }) {
  const [msgs, setMsgs] = useState<Msg[]>([])
  const [text, setText] = useState('')
  const [busy, setBusy] = useState(false)
  const end = useRef<HTMLDivElement>(null)
  useEffect(() => { if (msgs.length) end.current?.scrollIntoView({ block: 'nearest', behavior: 'smooth' }) }, [msgs])
  const ask = async (q: string) => {
    if (!q.trim() || busy) return
    setText(''); setBusy(true)
    setMsgs((m) => [...m, { me: true, text: q }])
    try {
      const r = await api('/assistant', 'POST', { question: q, alert_id: alertId ?? null })
      setMsgs((m) => [...m, { text: r.answer }])
    } catch (e) { setMsgs((m) => [...m, { text: (e as Error).message, failed: true }]) }
    setBusy(false)
  }
  return (
    <div className="chat">
      <div className="msgs" aria-live="polite">
        {msgs.map((m, i) => <div key={i} className={`msg ${m.me ? 'me' : ''} ${m.failed ? 'problem' : ''}`}>{m.text}</div>)}
        {busy && <div className="msg">Thinking…</div>}<div ref={end} />
      </div>
      <div className="suggest">{suggestions.map((s) => <button key={s} onClick={() => ask(s)} disabled={busy}>{s}</button>)}</div>
      <form onSubmit={(e) => { e.preventDefault(); ask(text) }}>
        <input value={text} onChange={(e) => setText(e.target.value)} maxLength={1000} aria-label="Your question" placeholder="Ask a question…" />
        <button className="btn primary" disabled={busy || !text.trim()} aria-label="Send"><Send /></button>
      </form>
    </div>
  )
}

export default function Assistant() {
  return (
    <>
      <div className="title-row"><h1>AI security assistant</h1>
        <p className="sub">Answers come from your own alerts. No outside AI service is used.</p></div>
      <Card className="assistant"><Chat suggestions={['Summarise the last 24 hours', 'Which IP addresses are riskiest?', 'What should I handle first?', 'What is a C2 Beacon?', 'What is Data Exfiltration?']} /></Card>
    </>
  )
}
