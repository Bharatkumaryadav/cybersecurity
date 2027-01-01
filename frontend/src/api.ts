import { useCallback, useEffect, useRef, useState } from 'react'

export type Severity = 'Critical' | 'High' | 'Medium' | 'Low'
export const SEVERITIES: Severity[] = ['Critical', 'High', 'Medium', 'Low']
export const STATUSES = ['Open', 'Investigating', 'Resolved', 'False Positive']

export interface User { email: string; must_change: boolean; name: string; role: 'admin' | 'analyst' }
export interface Reason { label: string; value?: number; normal?: number; weight: number }
export interface Alert {
  id: number; created: number; last_seen: number; remote_ip: string; port: number; inbound: boolean; process: string
  asset: string; threat: string; severity: Severity; score: number; confidence: number; count: number; status: string
  assignee: string | null; note: string; reasons: Reason[]; city: string | null; lat: number | null; lon: number | null
  simulated: boolean; blocked?: boolean
  threat_info?: { mitre: string; tactic: string; what: string; steps: string[] }
}
export interface Flow { ts: number; asset: string; remote_ip: string; port: number; inbound: boolean; process: string; verdict: string; confidence: number; bytes: number | null; simulated: boolean }
export interface Speed { up: number; down: number }
export interface Device { id: number | string; name: string; kind: 'local' | 'agent' | 'visitor'; platform: string; ip: string; people?: { name: string; you: boolean }[]; last_seen: number; online: boolean; critical_alerts: number }
export interface Talk { asset: string; remote_ip: string; process: string; bytes: number; verdict: string }
export interface Learning { learned: boolean; rows: number; needed: number }
export interface Tick { ts: number; flows: number; threats: number; blocked: number; ms: number }
export interface Origin { city: string; lat: number; lon: number; n: number; score: number }
export interface Overview {
  counts: Record<Severity, number>; total: number; active: number; hourly: number[]; events: number
  blocked_ips: number; score: { value: number; label: string }; actions: { text: string; gain: number; to: string }[]
  simulate: boolean; learning: Learning; ticks: Tick[]; origins: Origin[]; recent: Alert[]
}
export interface Report {
  id: number; created: number; title: string; kind: string; author: string; severity: Severity | null; alert_id: number | null
  body: { heading: string; text?: string; rows?: [string, string][]; items?: string[] }[]
}

const KEY = 'cybersentinel-token'
export const getToken = () => sessionStorage.getItem(KEY)
export const setToken = (t: string | null) => (t ? sessionStorage.setItem(KEY, t) : sessionStorage.removeItem(KEY))

export async function api<T = any>(path: string, method = 'GET', body?: unknown): Promise<T> {
  let res: Response
  try {
    res = await fetch('/api' + path, {
      method,
      headers: { 'Content-Type': 'application/json', ...(getToken() && { Authorization: `Bearer ${getToken()}` }) },
      body: body === undefined ? undefined : JSON.stringify(body),
    })
  } catch {
    throw new Error('Cannot reach the CyberSentinel server. Check that it is still running.')
  }
  if (res.ok) return res.headers.get('content-type')?.includes('json') ? res.json() : ((await res.text()) as T)
  if (res.status === 401 && getToken()) {
    setToken(null)
    location.assign('/')
  }
  const detail = (await res.json().catch(() => null))?.detail
  throw new Error(typeof detail === 'string' ? detail : Array.isArray(detail) ? detail.map((d) => `${d.loc?.at(-1)}: ${d.msg}`).join('. ') : `Request failed (${res.status})`)
}

/** Load data, optionally refreshing it on a timer while the tab is visible. */
export function useApi<T>(path: string | null, every = 0) {
  const [data, setData] = useState<T | null>(null)
  const [error, setError] = useState('')
  const current = useRef(path)
  current.current = path
  const reload = useCallback(async () => {
    if (!path) return
    try {
      const d = await api<T>(path)
      if (current.current === path) { setData(d); setError('') }
    } catch (e) {
      if (current.current === path) setError((e as Error).message)
    }
  }, [path])
  useEffect(() => {
    reload()
    if (!every) return
    const t = setInterval(() => document.hidden || reload(), every)
    return () => clearInterval(t)
  }, [reload, every])
  return { data, error, reload, setData }
}

export const ago = (ts: number) => {
  const s = Math.max(0, Date.now() / 1000 - ts)
  return s < 60 ? 'just now' : s < 3600 ? `${Math.floor(s / 60)} min ago` : s < 86400 ? `${Math.floor(s / 3600)}h ago` : `${Math.floor(s / 86400)}d ago`
}
export const clock = (ts: number) => new Date(ts * 1000).toLocaleString([], { dateStyle: 'medium', timeStyle: 'medium' })
export const bytes = (n: number) => {
  const u = ['B', 'KB', 'MB', 'GB', 'TB']
  let i = 0
  while (n >= 1000 && i < u.length - 1) { n /= 1000; i++ }
  return `${n.toFixed(n < 10 && i ? 1 : 0)} ${u[i]}`
}
export const num = (v: number) => v.toLocaleString(undefined, { maximumFractionDigits: v >= 100 ? 0 : 2 })
export const hourLabel = (i: number) => {
  const d = new Date(Date.now() - (23 - i) * 3600e3)
  d.setMinutes(0)
  return d.toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' })
}
