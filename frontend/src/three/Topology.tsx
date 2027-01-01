import { OrbitControls } from '@react-three/drei'
import { useMemo } from 'react'
import type { Flow } from '../api'
import Label from './Label'
import { Link, Packets, type V3 } from './Packets'
import Stage from './Stage'

export interface Asset { name: string; ip: string; kind: 'firewall' | 'server' | 'database' | 'endpoint'; criticality: number; critical_alerts: number }
const NET: V3 = [0, 0.9, -5.4]
const ROW: Record<string, number> = { firewall: -2.6, server: 0.2, database: 3, endpoint: 3 }

/** Internet at the back, then the firewall, servers, and data/workstations in front. */
function layout(assets: Asset[]) {
  const rows = new Map<number, Asset[]>()
  assets.forEach((a) => rows.set(ROW[a.kind], [...(rows.get(ROW[a.kind]) ?? []), a]))
  return new Map(assets.map((a) => {
    const row = rows.get(ROW[a.kind])!
    return [a.name, [(row.indexOf(a) - (row.length - 1) / 2) * 3.2, 0.4, ROW[a.kind]] as V3]
  }))
}

function Node({ a, p, pick }: { a: Asset; p: V3; pick: (name: string) => void }) {
  const hot = a.critical_alerts > 0
  return (
    <group position={p}>
      <mesh onClick={() => pick(a.name)} onPointerOver={() => (document.body.style.cursor = 'pointer')} onPointerOut={() => (document.body.style.cursor = '')}>
        {a.kind === 'database' ? <cylinderGeometry args={[0.42, 0.42, 0.8, 32]} /> : a.kind === 'endpoint' ? <boxGeometry args={[0.9, 0.5, 0.12]} />
          : a.kind === 'firewall' ? <octahedronGeometry args={[0.62]} /> : <boxGeometry args={[0.6, 0.9, 0.6]} />}
        <meshStandardMaterial color={hot ? '#f97316' : '#4b7fc4'} emissive={hot ? '#f97316' : '#1e3a8a'} emissiveIntensity={hot ? 0.35 : 0.3} roughness={0.35} metalness={0.4} />
      </mesh>
      <Label position={[0, -0.5, 0.95]} title={a.name} warn={a.critical_alerts ? `${a.critical_alerts} critical` : ''} />
    </group>
  )
}

export default function Topology({ assets, batch, pick }: { assets: Asset[]; batch: Flow[]; pick: (name: string) => void }) {
  const names = assets.map((a) => a.name).join()
  const at = useMemo(() => layout(assets), [names])
  const fw = at.get('Edge Firewall') ?? ([0, 0.4, -2.6] as V3)
  return (
    <Stage camera={{ position: [0, 8.4, 9.4], fov: 40 }} label="3D map of the demo company network: internet, firewall, servers, databases and workstations, with live traffic between them.">
      <ambientLight intensity={1} /><directionalLight position={[3, 8, 5]} intensity={2.4} />
      <gridHelper args={[24, 24, '#34507f', '#22314e']} position={[0, -0.1, 0]} />
      <mesh position={NET}><sphereGeometry args={[0.75, 24, 16]} /><meshBasicMaterial color="#60a5fa" wireframe transparent opacity={0.5} /></mesh>
      <Label position={[NET[0], NET[1] + 1.1, NET[2]]} title="Internet" />
      <Link a={NET} b={fw} />
      {assets.map((a) => <Node key={a.name} a={a} p={at.get(a.name)!} pick={pick} />)}
      {assets.filter((a) => a.kind !== 'firewall').map((a) => <Link key={a.name} a={fw} b={at.get(a.name)!} />)}
      <Packets batch={batch} route={(f) => {
        const end = f.simulated && at.get(f.asset)
        if (!end) return null
        const path = [NET, fw, ...(f.asset === 'Edge Firewall' ? [] : [end])]
        return f.inbound ? path : path.reverse()
      }} />
      <OrbitControls enablePan={false} enableZoom={false} maxPolarAngle={1.35} minPolarAngle={0.4} target={[0, 0, -0.1]} />
    </Stage>
  )
}
