import { useFrame } from '@react-three/fiber'
import { useEffect, useMemo, useRef } from 'react'
import * as THREE from 'three'
import type { Flow } from '../api'
import { calm } from './Stage'

export type V3 = [number, number, number]
const MAX = 160

export function Link({ a, b, color = '#5b7299' }: { a: V3; b: V3; color?: string }) {
  const g = useMemo(() => new THREE.BufferGeometry().setFromPoints([new THREE.Vector3(...a), new THREE.Vector3(...b)]), [a, b])
  return <lineSegments geometry={g}><lineBasicMaterial color={color} transparent opacity={0.6} /></lineSegments>
}

/** Every dot is one classified flow, drawn as it arrives. `route` gives its path, or null to skip it. */
export function Packets({ batch, route }: { batch: Flow[]; route: (f: Flow) => V3[] | null }) {
  const mesh = useRef<THREE.InstancedMesh>(null)
  const live = useRef<{ path: THREE.Vector3[]; t: number; bad: boolean }[]>([])
  const latest = useRef(route)
  latest.current = route
  useEffect(() => {
    for (const f of batch) {
      const path = latest.current(f)
      if (path && live.current.length < MAX) live.current.push({ path: path.map((p) => new THREE.Vector3(...p)), t: -Math.random() * 1.2, bad: f.verdict !== 'Benign' })
    }
  }, [batch])
  const tmp = useMemo(() => ({ m: new THREE.Matrix4(), v: new THREE.Vector3(), s: new THREE.Vector3(), q: new THREE.Quaternion(), ok: new THREE.Color('#60a5fa'), bad: new THREE.Color('#ff5a3c') }), [])
  useFrame((_, dt) => {
    live.current = live.current.filter((p) => (p.t += Math.min(dt, 0.1) * (calm ? 0.25 : 0.5)) < 1)
    live.current.forEach((p, i) => {
      const k = Math.max(0, p.t) * (p.path.length - 1), seg = Math.min(Math.floor(k), p.path.length - 2)
      tmp.v.lerpVectors(p.path[seg], p.path[seg + 1], k - seg)
      tmp.m.compose(tmp.v, tmp.q, tmp.s.setScalar(p.t < 0 ? 0 : p.bad ? 1.9 : 1))
      mesh.current!.setMatrixAt(i, tmp.m)
      mesh.current!.setColorAt(i, p.bad ? tmp.bad : tmp.ok)
    })
    mesh.current!.count = live.current.length
    mesh.current!.instanceMatrix.needsUpdate = true
    if (mesh.current!.instanceColor) mesh.current!.instanceColor.needsUpdate = true
  })
  return <instancedMesh ref={mesh} args={[undefined, undefined, MAX]} frustumCulled={false}><sphereGeometry args={[0.07, 10, 10]} /><meshBasicMaterial toneMapped={false} /></instancedMesh>
}
