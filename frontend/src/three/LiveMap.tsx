import { OrbitControls } from '@react-three/drei'
import { useMemo, useState } from 'react'
import { bytes, type Device, type Flow, type Talk } from '../api'
import Label from './Label'
import { Link, Packets, type V3 } from './Packets'
import Stage from './Stage'

const SHOWN = 11

const who = (d: Device) => (d.people ?? []).map((p) => (p.you ? 'You' : p.name)).join(', ')

/** Real traffic: the computers in front, the addresses they are talking to in an arc behind. */
export default function LiveMap({ devices, links, batch, pick }: { devices: Device[]; links: Talk[]; batch: Flow[]; pick: (q: string) => void }) {
  const [hover, setHover] = useState('')
  const near = useMemo(() => new Map(devices.map((d, i) => [d.name, [(i - (devices.length - 1) / 2) * Math.min(2.8, 13 / devices.length), 0.5, 2.7] as V3])), [devices.map((d) => d.name).join()])
  // Sorted by address so nodes keep their place between updates.
  const ips = [...new Set(links.map((l) => l.remote_ip))].slice(0, SHOWN).sort()
  const far = useMemo(() => new Map(ips.map((ip, i) => {
    const a = Math.PI * (0.06 + 0.88 * (ips.length === 1 ? 0.5 : i / (ips.length - 1)))
    return [ip, [-Math.cos(a) * 6.4, 0.6 + (i % 2) * 1.1, 1.2 - Math.sin(a) * 5] as V3]
  })), [ips.join()])
  const shown = links.filter((l) => far.has(l.remote_ip) && near.has(l.asset))
  const host = devices.find((d) => d.kind === 'local' && d.online)
  return (
    <Stage camera={{ position: [0, 6.4, 10], fov: 42 }} label={`3D map of real connections. ${devices.length} computers, talking to ${ips.length} addresses.`}>
      <ambientLight intensity={1.1} /><directionalLight position={[3, 8, 5]} intensity={2.4} />
      <gridHelper args={[26, 26, '#34507f', '#22314e']} position={[0, -0.1, 0]} />
      {shown.map((l) => <Link key={l.asset + l.remote_ip} a={near.get(l.asset)!} b={far.get(l.remote_ip)!} color={l.verdict === 'Benign' ? '#5b7299' : '#ff5a3c'} />)}
      {/* someone with the dashboard open is connected to the computer that runs it */}
      {host && devices.filter((d) => d.kind === 'visitor').map((d) => <Link key={d.id} a={near.get(d.name)!} b={near.get(host.name)!} color="#a78bfa" />)}
      {[...far].map(([ip, p]) => {
        const l = links.find((x) => x.remote_ip === ip)!
        const bad = l.verdict !== 'Benign'
        return (
          <group key={ip} position={p}>
            <mesh onClick={() => pick(ip)} onPointerOver={(e) => { e.stopPropagation(); setHover(ip) }} onPointerOut={() => setHover('')}>
              <icosahedronGeometry args={[0.34, 1]} /><meshStandardMaterial color={bad ? '#f05252' : '#4b7fc4'} emissive={bad ? '#f05252' : '#1e3a8a'} emissiveIntensity={0.4} flatShading />
            </mesh>
            <Label position={[0, 0.72, 0]} front={hover === ip} title={l.process || ip} small={hover === ip ? [ip, `${bytes(l.bytes)} in 5 min`] : []} warn={bad ? l.verdict : ''} />
          </group>)
      })}
      {devices.map((d) => (
        <group key={d.id} position={near.get(d.name)!}>
          <mesh position={[0, 0.25, 0]}><boxGeometry args={[1.3, 0.85, 0.08]} /><meshStandardMaterial color={d.critical_alerts ? '#f97316' : d.kind === 'visitor' ? '#8b5cf6' : d.online ? '#10b981' : '#64748b'} roughness={0.35} metalness={0.4} /></mesh>
          <mesh position={[0, -0.2, 0.35]}><boxGeometry args={[1.5, 0.08, 0.8]} /><meshStandardMaterial color="#94a3b8" roughness={0.4} metalness={0.6} /></mesh>
          <Label position={[0, -0.55, 1]} title={d.name} small={[who(d) && (d.kind === 'visitor' ? (who(d) === 'You' ? 'You' : '') : `Used by ${who(d).replace("You", "you")}`), !d.online && 'Offline'].filter((t): t is string => !!t)} warn={d.critical_alerts ? `${d.critical_alerts} critical` : ''} />
        </group>))}
      <Packets batch={batch} route={(f) => {
        const a = !f.simulated && near.get(f.asset), b = far.get(f.remote_ip)
        return a && b ? (f.inbound ? [b, a] : [a, b]) : null
      }} />
      <OrbitControls enablePan={false} enableZoom={false} maxPolarAngle={1.35} minPolarAngle={0.4} target={[0, 0.3, -0.3]} />
    </Stage>
  )
}
