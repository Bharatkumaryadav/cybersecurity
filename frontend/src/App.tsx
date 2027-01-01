import { Bell, BellOff, Bot, Bug, ChartLine, CodeXml, FileText, Fish, LogOut, MonitorSmartphone, Network as NetIcon, Search, Settings, Shield, ShieldAlert, UserX } from 'lucide-react'
import { lazy, Suspense, useEffect, useState, type FormEvent } from 'react'
import { Link, Navigate, NavLink, Route, Routes, useLocation, useNavigate } from 'react-router-dom'
import { api, getToken, setToken, useApi, type Alert, type User } from './api'
import { setAlarm, sound, useAlarmOn } from './alarm'
import { LiveProvider, useLive } from './live'
import { useReveal } from './reveal'
import { Badge, Loading, Problem } from './ui'
import Account from './pages/Account'
import Admin from './pages/Admin'
import Alerts from './pages/Alerts'
import Assistant from './pages/Assistant'
import Devices from './pages/Devices'
import Ips from './pages/Ips'
import Patterns from './pages/Patterns'
import Phishing from './pages/Phishing'
import Reports from './pages/Reports'

// These pull in the 3D library, so they load separately.
const Dashboard = lazy(() => import('./pages/Dashboard'))
const Network = lazy(() => import('./pages/Network'))
const Code = lazy(() => import('./pages/Code'))

const NAV = [
  ['/', 'Dashboard', ChartLine], ['/network', 'Network', NetIcon], ['/alerts', 'Alerts', ShieldAlert], ['/ips', 'Suspicious IPs', UserX],
  ['/patterns', 'Patterns', Bug], ['/phishing', 'Phishing', Fish], ['/reports', 'Reports', FileText], ['/assistant', 'Assistant', Bot],
] as const

export default function App() {
  const [user, setUser] = useState<User | null>(null)
  const [checking, setChecking] = useState(!!getToken())
  useEffect(() => {
    if (getToken()) api<User>('/auth/me').then(setUser).catch(() => {}).finally(() => setChecking(false))
  }, [])
  if (checking) return <Loading />
  if (user?.must_change) return <main className="login"><Account user={user} done={setUser} /></main>
  return user ? <LiveProvider><Shell user={user} setUser={setUser} /></LiveProvider> : <Login done={setUser} />
}

const Copyright = () => <footer className="copyright">© 2027 Bharat Yadav. All rights reserved.</footer>

function Login({ done }: { done: (u: User) => void }) {
  const { data: state } = useApi<{ first: boolean; remote: boolean; mail: boolean }>('/auth/state')
  const [mode, setMode] = useState<'in' | 'up' | 'forgot' | null>(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [asked, setAsked] = useState(false)
  const up = (mode ?? (state?.first ? 'up' : 'in')) === 'up'
  const submit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault()
    const { confirm, ...f } = Object.fromEntries(new FormData(e.currentTarget)) as Record<string, string>
    if (up && f.password !== confirm) return setError('The two passwords do not match.')
    setBusy(true); setError('')
    try {
      const r = await api<{ token: string; user: User; waiting?: boolean }>(up ? '/auth/signup' : '/auth/login', 'POST', f)
      if (r.waiting) { setAsked(true); setMode('in'); setBusy(false); return }
      setToken(r.token)
      done(r.user)
    } catch (e) { setError((e as Error).message); setBusy(false) }
  }
  const pick = (m: 'in' | 'up') => { setMode(m); setError(''); setAsked(false) }
  if (mode === 'forgot') return <Forgot mail={!!state?.mail} back={() => pick('in')} done={done} />
  return (
    <main className="login">
      <form className="card" onSubmit={submit} key={String(up)}>
        <span className="logo"><Shield /></span>
        <h1>CyberSentinel</h1>
        <div className="seg wide"><button type="button" aria-pressed={!up} onClick={() => pick('in')}>Sign in</button><button type="button" aria-pressed={up} onClick={() => pick('up')}>Sign up</button></div>
        {asked && <p className="notice" role="status">Your account was created. Sign in here once an admin has approved it.</p>}
        {up && state?.remote && <p className="sub">{state.first ? 'The first account must be created on the computer that runs CyberSentinel.' : 'An admin has to approve your account before you can sign in.'}</p>}
        {up && state?.first && !state.remote && <p className="sub">You are the first person here, so your account will be the admin.</p>}
        {up && <label>Name<input name="name" autoComplete="name" maxLength={60} required autoFocus /></label>}
        <label>Email<input name="email" type="email" autoComplete="username" required autoFocus={!up} /></label>
        <label>Password<input name="password" type="password" autoComplete={up ? 'new-password' : 'current-password'} minLength={up ? 10 : undefined} placeholder={up ? '10 characters or more' : ''} required /></label>
        {up && <label>Repeat password<input name="confirm" type="password" autoComplete="new-password" required /></label>}
        <Problem text={error} />
        <button className="btn primary" disabled={busy}>{busy ? 'Please wait…' : up ? 'Create account' : 'Sign in'}</button>
        {!up && <button type="button" className="linky" onClick={() => setMode('forgot')}>Forgot your password?</button>}
      </form>
      <Copyright />
    </main>
  )
}

/** Step 1: your email. Step 2: the code we emailed and a new password. Without email set up, the admin is told instead. */
function Forgot({ mail, back, done }: { mail: boolean; back: () => void; done: (u: User) => void }) {
  const [email, setEmail] = useState('')
  const [step, setStep] = useState<'ask' | 'code' | 'admin'>('ask')
  const [error, setError] = useState('')
  const [note, setNote] = useState('')
  const [busy, setBusy] = useState(false)
  const run = async (job: () => Promise<void>) => { setBusy(true); setError(''); setNote(''); try { await job() } catch (e) { setError((e as Error).message) } setBusy(false) }
  const ask = () => run(async () => { setStep((await api<{ mail: boolean }>('/auth/forgot', 'POST', { email })).mail ? 'code' : 'admin'); if (step === 'code') setNote('If the account exists, a new code is on its way. The old one no longer works.') })
  const submit = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault()
    if (step === 'ask') return void ask()
    const f = Object.fromEntries(new FormData(e.currentTarget)) as Record<string, string>
    if (f.new !== f.confirm) return setError('The two passwords do not match.')
    void run(async () => {
      const r = await api<{ token: string; user: User }>('/auth/reset', 'POST', { email, code: f.code, new: f.new })
      setToken(r.token)
      done(r.user)
    })
  }
  return (
    <main className="login">
      <form className="card" onSubmit={submit} key={step}>
        <span className="logo"><Shield /></span>
        <h1>{step === 'code' ? 'Check your email' : step === 'admin' ? 'Your admin was told' : 'Forgot your password?'}</h1>
        {step === 'ask' && <>
          <p className="sub">{mail ? 'Enter your email and we will send you a code.' : 'Enter your email and we will ask your admin to reset your password.'}</p>
          <label>Email<input type="email" autoComplete="username" value={email} onChange={(e) => setEmail(e.target.value)} maxLength={254} required autoFocus /></label>
        </>}
        {step === 'code' && <>
          <p className="sub">If {email} has an account, a code is on its way. It works for 15 minutes. Look in spam too.</p>
          <label>Code<input name="code" inputMode="numeric" autoComplete="one-time-code" minLength={8} maxLength={20} placeholder="8 digits" required autoFocus /></label>
          <label>New password<input name="new" type="password" autoComplete="new-password" minLength={10} placeholder="10 characters or more" required /></label>
          <label>Repeat new password<input name="confirm" type="password" autoComplete="new-password" required /></label>
        </>}
        {step === 'admin' && <>
          <p className="sub">If {email} has an account, your admin now sees your request. They will give you a temporary password to sign in with.</p>
          <p className="sub">Are you the only admin? On the computer that runs CyberSentinel, open a terminal in the project folder and run:</p>
          <code className="block">cd backend && .venv/bin/python -m app.reset_password {email}</code>
        </>}
        <Problem text={error} />
        {note && <p className="notice" role="status">{note}</p>}
        {step !== 'admin' && <button className="btn primary" disabled={busy}>{busy ? 'Please wait…' : step === 'code' ? 'Save and sign in' : mail ? 'Send code' : 'Ask my admin'}</button>}
        {step === 'code' && <button type="button" className="linky" onClick={ask} disabled={busy}>Send a new code</button>}
        <button type="button" className="linky" onClick={back}>Back to sign in</button>
      </form>
      <Copyright />
    </main>
  )
}

function Shell({ user, setUser }: { user: User; setUser: (u: User) => void }) {
  const go = useNavigate()
  const { pathname } = useLocation()
  const { connected } = useLive()
  const alarm = useAlarmOn()
  useReveal()
  useEffect(() => { window.scrollTo(0, 0) }, [pathname])
  const signOut = async () => { await api('/auth/logout', 'POST').catch(() => {}); setToken(null); location.assign('/') }
  return (
    <div className="shell">
      <div className="progress" aria-hidden="true" />
      <nav className="rail" aria-label="Main">
        <Link to="/" className="logo" aria-label="CyberSentinel home"><Shield /></Link>
        {NAV.map(([to, label, Icon]) => <NavLink key={to} to={to} end={to === '/'}><Icon /><span>{label}</span></NavLink>)}
        <NavLink to="/code"><CodeXml /><span>Code checker</span></NavLink>
        {user.role === 'admin' && <><NavLink to="/computers"><MonitorSmartphone /><span>Computers</span></NavLink><NavLink to="/admin"><Settings /><span>Admin</span></NavLink></>}
      </nav>
      <div className="panel">
        <header className="top">
          <div className="pills">
            <NavLink to="/" end><ChartLine />Security Monitoring</NavLink>
            <NavLink to="/patterns"><Bug />Threat Analysis</NavLink>
            <NavLink to="/reports"><FileText />Incident Reports</NavLink>
          </div>
          <form className="search" role="search" onSubmit={(e) => { e.preventDefault(); go('/alerts?q=' + encodeURIComponent(String(new FormData(e.currentTarget).get('q')))) }}>
            <Search /><input name="q" aria-label="Search threats" placeholder="Search threats, IPs, assets…" />
          </form>
          <div className="who"><span className={`dot ${connected ? 'on' : ''}`} title={connected ? 'Live' : 'Reconnecting'} />
            <Link to="/account" className="me"><b>{user.name}</b><small>{user.role === 'admin' ? 'Administrator' : 'Security Analyst'}</small></Link>
            <button className="icon-btn" onClick={() => setAlarm(!alarm)} aria-pressed={alarm} aria-label="Alarm sound" data-tip={alarm ? 'Alarm sound is on' : 'Alarm sound is off'}>{alarm ? <Bell /> : <BellOff />}</button>
            <button className="icon-btn" onClick={signOut} aria-label="Sign out" data-tip="Sign out"><LogOut /></button>
          </div>
        </header>
        {!connected && <p className="offline" role="status">Connecting to the live feed…</p>}
        <main>
          <Suspense fallback={<Loading />}>
            <Routes>
              <Route path="/" element={<Dashboard user={user} />} />
              <Route path="/network" element={<Network />} />
              <Route path="/alerts/:id?" element={<Alerts user={user} />} />
              <Route path="/ips" element={<Ips />} />
              <Route path="/patterns" element={<Patterns />} />
              <Route path="/phishing" element={<Phishing />} />
              <Route path="/reports/:id?" element={<Reports />} />
              <Route path="/assistant" element={<Assistant />} />
              <Route path="/code" element={<Code />} />
              <Route path="/account" element={<Account user={user} done={setUser} />} />
              {user.role === 'admin' && <><Route path="/admin" element={<Admin me={user} />} /><Route path="/computers" element={<Devices />} /></>}
              <Route path="*" element={<Navigate to="/" replace />} />
            </Routes>
          </Suspense>
        </main>
        <Copyright />
      </div>
      <Toasts user={user} />
    </div>
  )
}

/** Pops up and sounds the alarm once for each new critical alert. */
function Toasts({ user }: { user: User }) {
  const { alerts, news } = useLive()
  const [hidden, setHidden] = useState(0)
  const latest = news.filter((n) => n.id > hidden && n.email !== user.email && (!n.adminOnly || user.role === 'admin')).at(-1)
  useEffect(() => {
    if (!latest) return
    const t = setTimeout(() => setHidden(latest.id), latest.adminOnly ? 20000 : 8000)
    return () => clearTimeout(t)
  }, [latest?.id])
  const [shown, setShown] = useState<Alert[]>([])
  const [seen] = useState(() => new Set<number>())
  useEffect(() => {
    const fresh = alerts.filter((a) => a.severity === 'Critical' && !seen.has(a.id))
    if (!fresh.length) return
    fresh.forEach((a) => seen.add(a.id))
    sound('threat')
    setShown((s) => [...fresh, ...s].slice(0, 2))
    setTimeout(() => setShown((s) => s.filter((a) => !fresh.includes(a))), 8000)
  }, [alerts, seen])
  return (
    <div className="toasts" role="status">
      {latest && <Link to={latest.to} className="calm" onClick={() => setHidden(latest.id)}><MonitorSmartphone /><span><b>{latest.title}</b>{latest.text}</span></Link>}
      {shown.map((a) => <Link key={a.id} to={`/alerts/${a.id}`} onClick={() => setShown((s) => s.filter((x) => x !== a))}><Badge s="Critical" /><span><b>{a.threat}</b>{a.asset}</span></Link>)}
    </div>
  )
}
