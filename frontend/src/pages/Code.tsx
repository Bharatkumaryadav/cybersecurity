import { Check, Copy } from 'lucide-react'
import { useRef, useState } from 'react'
import { sound, unlockSound } from '../alarm'
import { ago, api, useApi } from '../api'
import Guard3D, { type Mood } from '../three/Guard3D'
import { Badge, Card, Problem } from '../ui'

interface Issue { kind: 'threat' | 'security' | 'bug'; severity: string; line: number; title: string; why: string; advice: string; before: string; after: string }
interface Result {
  language: string | null; guessed: string | null; sure: number; left: number; fixed: string | null; issues: Issue[]
  about: { functions: number; classes: number; lines: number; purpose: string[] } | null; explanation: { line: number; code: string; text: string }[]
}
interface Info { languages: string[]; history: { id: number; at: number; language: string; lines: number; threat: number; security: number; bug: number }[] }

const EXAMPLE = `def login(user, password)
    query = "SELECT * FROM users WHERE name = '" + user + "'"
    if user = "admin":
        pritn("Welcome"
    return eval(password)
`
const KIND = { threat: 'Threat', security: 'Weak spot', bug: 'Bug' }
const many = (n: number, word: string) => `${n} ${word}${n === 1 ? '' : 's'}`

export default function Code() {
  const { data: info, reload } = useApi<Info>('/code')
  const [code, setCode] = useState('')
  const [language, setLanguage] = useState('')
  const [r, setResult] = useState<Result | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [copied, setCopied] = useState(false)
  const results = useRef<HTMLDivElement>(null)

  const check = async (text = code) => {
    if (!text.trim() || busy) return
    unlockSound()
    setBusy(true); setError(''); setCopied(false)
    try {
      const [res] = await Promise.all([api<Result>('/code/check', 'POST', { code: text, language: language || null }), new Promise((f) => setTimeout(f, 600))])
      setResult(res)
      if (res.issues.length) sound(res.issues.some((i) => i.kind === 'threat') ? 'threat' : 'bug')
      reload()
      setTimeout(() => results.current?.scrollIntoView({ behavior: 'smooth', block: 'start' }), 60)
    } catch (e) { setError((e as Error).message) }
    setBusy(false)
  }
  const count = (k: Issue['kind']) => r?.issues.filter((i) => i.kind === k).length ?? 0
  const mood: Mood = busy ? 'scanning' : !r?.language ? 'idle' : count('threat') ? 'threat' : r.issues.length ? 'bugs' : 'safe'
  const headline = !r ? 'Paste code to begin' : !r.language ? 'This does not look like code' : count('threat') ? 'Danger: do not run this code' : r.issues.length ? `${many(r.issues.length, 'problem')} found` : 'No known problems found'
  const byLine = new Map<number, Issue[]>()
  r?.issues.forEach((i) => byLine.set(i.line, [...(byLine.get(i.line) ?? []), i]))
  return (
    <>
      <div className="title-row"><h1>Code checker</h1><p className="sub">Your code is only read, never run, and it is not saved.</p></div>
      <div className="code-top">
        <Card title="Paste your code" action={<button className="btn small" onClick={() => { setCode(EXAMPLE); setLanguage(''); void check(EXAMPLE) }} disabled={busy}>Try an example</button>}>
          <textarea className="mono code-in" value={code} onChange={(e) => setCode(e.target.value)} maxLength={60000} spellCheck={false} autoCapitalize="off" aria-label="Your code" placeholder="Paste any code here…" />
          <Problem text={error} />
          <div className="code-actions">
            <label>Language<select value={language} onChange={(e) => setLanguage(e.target.value)}><option value="">Find it for me</option>{info?.languages.map((l) => <option key={l}>{l}</option>)}</select></label>
            <button className="btn primary" onClick={() => check()} disabled={busy || !code.trim()}>{busy ? 'Checking…' : 'Check code'}</button>
          </div>
        </Card>
        <Card className={`guard ${mood}`}>
          <Guard3D mood={mood} />
          <div role="status"><h2>{busy ? 'Checking…' : headline}</h2>
            {r?.language && !busy && <p className="sub">This is {r.language}{r.about?.purpose.length ? `, used for ${r.about.purpose.join(' and ')}` : ''}. {many(r.about!.lines, 'line')}, {many(r.about!.functions, 'function')}.{r.language === r.guessed && r.sure < 0.5 ? ' Not fully sure: pick the language if this is wrong.' : ''}</p>}
            {r && !r.language && !busy && <p className="sub">If it is code, pick its language and check again.</p>}</div>
        </Card>
      </div>

      {r?.language && <div ref={results} className="code-results">
        {r.issues.length > 0 && <Card title="What is wrong" action={<span className="sub">{(['threat', 'security', 'bug'] as const).filter(count).map((k) => many(count(k), KIND[k].toLowerCase())).join(', ')}</span>}>
          <ol className="issues">{r.issues.map((i) => <li key={i.line + i.title} className={i.kind}>
            <div><Badge s={i.severity} /><b>{i.title}</b><span className="tag">{KIND[i.kind]}, line {i.line}</span></div>
            <p>{i.why} {!i.after && i.advice}</p>
            {i.after ? <div className="diff"><code className="old"><span>Yours</span>{i.before}</code><code className="new"><span>Correct</span>{i.after}</code></div> : i.before && <code className="block">{i.before}</code>}
          </li>)}</ol>
        </Card>}
        {r.fixed && !count('threat') && <Card title="Corrected code" action={<button className="btn small" onClick={async () => { await navigator.clipboard.writeText(r.fixed!); setCopied(true) }}>{copied ? <Check /> : <Copy />}{copied ? 'Copied' : 'Copy'}</button>}>
          <pre className="mono out">{r.fixed}</pre>
          <p className="sub">{r.left ? 'Some of it could not be corrected safely. See the list above. ' : ''}{r.issues.some((i) => !i.after) ? 'Problems without a "Correct" line still need you to change them. ' : ''}Read it before you use it.</p>
        </Card>}
        <Card title="Line by line" action={r.fixed ? <span className="sub">Shown with typing mistakes already corrected</span> : undefined}>
          <ol className="lines">{r.explanation.map((l) => <li key={l.line} className={byLine.has(l.line) ? 'bad' : ''}>
            <span className="n">{l.line}</span><code>{l.code}</code><p>{l.text}{byLine.get(l.line)?.map((i) => <b key={i.title}>{i.title}</b>)}</p></li>)}</ol>
        </Card>
      </div>}

      {!!info?.history.length && <Card title="Your last checks"><div className="table-wrap"><table><thead><tr><th>When</th><th>Language</th><th className="r">Lines</th><th className="r">Threats</th><th className="r">Weak spots</th><th className="r">Bugs</th></tr></thead>
        <tbody>{info.history.map((h) => <tr key={h.id}><td>{ago(h.at)}</td><td>{h.language}</td><td className="r">{h.lines}</td><td className="r">{h.threat}</td><td className="r">{h.security}</td><td className="r">{h.bug}</td></tr>)}</tbody></table></div></Card>}
    </>
  )
}
