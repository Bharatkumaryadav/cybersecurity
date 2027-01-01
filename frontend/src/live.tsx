import { createContext, useContext, useEffect, useState, type ReactNode } from 'react'
import { getToken, type Alert, type Flow, type Speed, type Tick } from './api'

interface Live { connected: boolean; ticks: Tick[]; flows: Flow[]; batch: Flow[]; alerts: Alert[]; speed: Speed[]; people: number; news: { id: number; title: string; text: string; to: string; adminOnly?: boolean; email?: string }[] }
const empty: Live = { connected: false, ticks: [], flows: [], batch: [], alerts: [], speed: [], people: 0, news: [] }
const Ctx = createContext<Live>(empty)
export const useLive = () => useContext(Ctx)

/** One WebSocket for the whole app, reconnecting if the server restarts. */
export function LiveProvider({ children }: { children: ReactNode }) {
  const [live, setLive] = useState(empty)
  useEffect(() => {
    let ws: WebSocket, timer: ReturnType<typeof setTimeout>, wait = 1000, stopped = false
    const open = () => {
      ws = new WebSocket(`${location.protocol === 'https:' ? 'wss' : 'ws'}://${location.host}/ws`)
      ws.onopen = () => ws.send(getToken() ?? '')
      ws.onmessage = (e) => {
        wait = 1000
        const m = JSON.parse(e.data)
        if (['people', 'waiting', 'asked'].includes(m.type)) {
          const item = m.type === 'waiting' ? { id: Date.now(), title: `${m.name} wants to join`, text: 'Approve or refuse', to: '/admin', adminOnly: true }
            : m.type === 'asked' ? { id: Date.now(), title: `${m.name} forgot their password`, text: 'Reset it on the Admin page', to: '/admin', adminOnly: true }
            : m.joined && { id: Date.now(), title: `${m.joined.name} connected`, text: m.joined.system ? `Using ${m.joined.system}` : 'Opened the dashboard', to: '/network', email: m.joined.email }
          return setLive((l) => ({ ...l, connected: true, people: l.people + 1, news: item ? [...l.news, item].slice(-20) : l.news }))
        }
        setLive((l) => m.type === 'speed'
          ? { ...l, connected: true, speed: [...l.speed, m.host].slice(-60) }
          : { ...l, connected: true, batch: m.flows, alerts: m.alerts, ticks: [...l.ticks, m.tick].slice(-120),
              flows: [...m.flows.slice().reverse(), ...l.flows].slice(0, 60) })
      }
      ws.onclose = () => {
        if (stopped) return
        setLive((l) => ({ ...l, connected: false }))
        timer = setTimeout(open, wait)
        wait = Math.min(wait * 2, 15000)
      }
    }
    open()
    return () => { stopped = true; clearTimeout(timer); ws.close() }
  }, [])
  return <Ctx.Provider value={live}>{children}</Ctx.Provider>
}
