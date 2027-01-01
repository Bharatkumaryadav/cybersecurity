import { useLayoutEffect, useRef, useState, type PointerEvent, type ReactNode } from 'react'
import { num, type Severity } from './api'

export function Card({ title, action, children, className = '', tilt = false }: { title?: ReactNode; action?: ReactNode; children: ReactNode; className?: string; tilt?: boolean }) {
  const ref = useRef<HTMLElement>(null)
  const move = (e: PointerEvent) => {
    if (!tilt || e.pointerType !== 'mouse' || matchMedia('(prefers-reduced-motion: reduce)').matches) return
    const r = ref.current!.getBoundingClientRect()
    ref.current!.style.transform = `perspective(900px) rotateX(${(0.5 - (e.clientY - r.top) / r.height) * 5}deg) rotateY(${((e.clientX - r.left) / r.width - 0.5) * 6}deg)`
  }
  return (
    <section ref={ref} className={`card ${className}`} onPointerMove={move} onPointerLeave={() => tilt && (ref.current!.style.transform = '')}>
      {(title || action) && <header className="card-head"><h2>{title}</h2>{action}</header>}
      {children}
    </section>
  )
}

export const Badge = ({ s }: { s: Severity | string }) => <span className={`badge ${s.toLowerCase().replace(' ', '-')}`}>{s}</span>
export const Problem = ({ text }: { text: string }) => (text ? <p className="problem" role="alert">{text}</p> : null)
export const Empty = ({ children }: { children: ReactNode }) => <p className="empty">{children}</p>
export const Loading = () => <p className="empty">Loading…</p>

export function useWidth<T extends HTMLElement>() {
  const ref = useRef<T>(null)
  const [w, setW] = useState(0)
  useLayoutEffect(() => {
    const el = ref.current!
    setW(el.clientWidth)
    const o = new ResizeObserver(() => setW(el.clientWidth))
    o.observe(el)
    return () => o.disconnect()
  }, [])
  return [ref, w] as const
}

/** Single-series area chart with a crosshair tooltip. */
export function Area({ data, label, name, color, height = 130, axis = true, max, fmt = num }: { data: number[]; label: (i: number) => string; name: string; color: string; height?: number; axis?: boolean; max?: number; fmt?: (v: number) => string }) {
  const [ref, w] = useWidth<HTMLDivElement>()
  const [hover, setHover] = useState<number | null>(null)
  const left = axis ? (fmt === num ? 30 : 52) : 4, bottom = axis ? 20 : 4, top = 8
  const raw = Math.max(max ?? 0, ...data, 1)
  const step = 10 ** Math.floor(Math.log10(raw))
  const peak = axis ? [1, 2, 4, 5, 10].map((k) => k * step).find((k) => k >= raw)! : raw
  const x = (i: number) => left + (i / Math.max(1, data.length - 1)) * (w - left - 8)
  const y = (v: number) => top + (1 - v / peak) * (height - top - bottom)
  const line = data.map((v, i) => `${i ? 'L' : 'M'}${x(i).toFixed(1)},${y(v).toFixed(1)}`).join('')
  const h = hover !== null && hover < data.length ? hover : null
  const ticks = [0, Math.floor((data.length - 1) / 2), data.length - 1]
  return (
    <div className="chart" ref={ref} style={{ height }}
      onPointerMove={(e) => {
        const r = ref.current!.getBoundingClientRect()
        setHover(Math.max(0, Math.min(data.length - 1, Math.round(((e.clientX - r.left - left) / (w - left - 8)) * (data.length - 1)))))
      }}
      onPointerLeave={() => setHover(null)}>
      {w > 0 && data.length > 1 && (
        <svg width={w} height={height} role="img" aria-label={`${name}. Latest ${fmt(data.at(-1)!)}, highest ${fmt(Math.max(...data))}.`}>
          {axis && [0, peak / 2, peak].filter(Number.isInteger).map((v) => (
            <g key={v}><line x1={left} x2={w - 8} y1={y(v)} y2={y(v)} className="grid" /><text x={left - 6} y={y(v) + 4} textAnchor="end">{fmt(v)}</text></g>
          ))}
          {axis && ticks.map((i, k) => <text key={i} x={x(i)} y={height - 4} textAnchor={k === 0 ? 'start' : k === 2 ? 'end' : 'middle'}>{label(i)}</text>)}
          <path d={`${line}L${x(data.length - 1)},${y(0)}L${x(0)},${y(0)}Z`} fill={color} opacity={0.18} />
          <path d={line} fill="none" stroke={color} strokeWidth={2} strokeLinejoin="round" strokeLinecap="round" />
          {h !== null && <><line x1={x(h)} x2={x(h)} y1={top} y2={height - bottom} className="cross" /><circle cx={x(h)} cy={y(data[h])} r={5} fill={color} className="ring" /></>}
        </svg>
      )}
      {h !== null && <div className="tip" style={{ left: Math.min(Math.max(x(h), 60), w - 60), top: 0 }}><b>{fmt(data[h])}</b> {label(h)}</div>}
    </div>
  )
}

/** One-hue heat cell: brighter means more. */
export const heat = (v: number, max: number) => (v ? `color-mix(in oklab, #338ced ${Math.round(25 + 75 * (v / max))}%, #26344d)` : '#26344d')

export function Meter({ value, max = 100, color }: { value: number; max?: number; color: string }) {
  return <div className="meter" style={{ background: `color-mix(in oklab, ${color} 22%, #1f2937)` }}><i style={{ width: `${Math.min(100, (value / max) * 100)}%`, background: color }} /></div>
}
export const riskColor = (v: number) => (v >= 85 ? '#f05252' : v >= 70 ? '#fb923c' : v >= 45 ? '#eab308' : '#338ced')
