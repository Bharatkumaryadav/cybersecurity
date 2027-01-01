import { OrbitControls } from '@react-three/drei'
import { useFrame } from '@react-three/fiber'
import { useMemo, useRef } from 'react'
import * as THREE from 'three'
import Stage, { calm } from './Stage'

export type Mood = 'idle' | 'scanning' | 'safe' | 'bugs' | 'threat'
const COLOR: Record<Mood, string> = { idle: '#4b8fe2', scanning: '#f97316', safe: '#10b981', bugs: '#eab308', threat: '#f05252' }
const SAYS: Record<Mood, string> = { idle: 'waiting for code', scanning: 'checking the code', safe: 'nothing found', bugs: 'problems found', threat: 'a threat was found' }

function shield(size: number) {
  const s = new THREE.Shape()
  s.moveTo(0, 1.35 * size)
  s.bezierCurveTo(0.45 * size, 1.1 * size, 0.8 * size, 1 * size, 1.12 * size, 0.98 * size)
  s.bezierCurveTo(1.16 * size, -0.1 * size, 0.75 * size, -0.95 * size, 0, -1.4 * size)
  s.bezierCurveTo(-0.75 * size, -0.95 * size, -1.16 * size, -0.1 * size, -1.12 * size, 0.98 * size)
  s.bezierCurveTo(-0.8 * size, 1 * size, -0.45 * size, 1.1 * size, 0, 1.35 * size)
  return s
}
const bevel = (depth: number) => ({ depth, bevelEnabled: true, bevelSize: 0.06, bevelThickness: 0.07, bevelSegments: 5, curveSegments: 32 })

function Model({ mood }: { mood: Mood }) {
  const body = useRef<THREE.Group>(null), ringA = useRef<THREE.Mesh>(null), ringB = useRef<THREE.Mesh>(null), beam = useRef<THREE.Mesh>(null), blocks = useRef<THREE.Group>(null)
  const [outer, inner] = useMemo(() => [new THREE.ExtrudeGeometry(shield(1), bevel(0.26)), new THREE.ExtrudeGeometry(shield(0.78), bevel(0.1))], [])
  const target = useMemo(() => new THREE.Color(), [])
  const glow = useMemo(() => new THREE.MeshStandardMaterial({ color: COLOR.idle, emissive: COLOR.idle, emissiveIntensity: 0.4, roughness: 0.3 }), [])
  const spots = useMemo(() => Array.from({ length: 14 }, (_, i) => ({ a: (i / 14) * Math.PI * 2, y: Math.sin(i * 2.4) * 1.1, s: 0.12 + (i % 3) * 0.05 })), [])
  useFrame(({ clock }, dt) => {
    const t = clock.elapsedTime, busy = mood === 'scanning', k = calm ? 0.15 : 1
    glow.color.lerp(target.set(COLOR[mood]), Math.min(1, dt * 5)); glow.emissive.copy(glow.color)
    glow.emissiveIntensity = mood === 'threat' ? 0.6 + Math.sin(t * 7 * k) * 0.4 : 0.4
    body.current!.position.y = Math.sin(t * 1.3) * 0.07 * k
    body.current!.rotation.y = Math.sin(t * 0.7) * 0.32 * k
    ringA.current!.rotation.z += dt * (busy ? 3 : 0.35) * k
    ringB.current!.rotation.z -= dt * (busy ? 2.2 : 0.25) * k
    blocks.current!.rotation.y += dt * (busy ? 1.8 : 0.22) * k
    beam.current!.visible = busy
    beam.current!.position.y = Math.sin(t * 4) * 1.25
  })
  return (
    <>
      <group ref={body}>
        <mesh geometry={outer} position={[0, 0, -0.13]}><meshStandardMaterial color="#8ea3c0" metalness={0.75} roughness={0.28} /></mesh>
        <mesh geometry={inner} position={[0, 0, 0.16]}><meshStandardMaterial color="#1c2c49" metalness={0.35} roughness={0.4} /></mesh>
        {/* the padlock on the front */}
        <group position={[0, -0.05, 0.42]}>
          <mesh material={glow} position={[0, -0.16, 0]}><boxGeometry args={[0.78, 0.6, 0.2]} /></mesh>
          <mesh material={glow} position={[0, 0.16, 0]}><torusGeometry args={[0.25, 0.065, 14, 32, Math.PI]} /></mesh>
          <mesh position={[0, -0.1, 0.11]} rotation={[Math.PI / 2, 0, 0]}><cylinderGeometry args={[0.085, 0.085, 0.04, 24]} /><meshStandardMaterial color="#0b1222" /></mesh>
          <mesh position={[0, -0.23, 0.11]}><boxGeometry args={[0.065, 0.2, 0.04]} /><meshStandardMaterial color="#0b1222" /></mesh>
        </group>
        <mesh ref={beam} position={[0, 0, 0.55]} visible={false}><boxGeometry args={[2.3, 0.03, 0.03]} /><meshBasicMaterial color="#fdba74" toneMapped={false} /></mesh>
      </group>
      <group rotation={[1.25, 0.2, 0]}><mesh ref={ringA} material={glow}><torusGeometry args={[2.05, 0.03, 10, 90, Math.PI * 1.6]} /></mesh></group>
      <group rotation={[1.5, -0.25, 0]}><mesh ref={ringB}><torusGeometry args={[2.4, 0.022, 10, 90, Math.PI * 1.3]} /><meshStandardMaterial color="#7f93b2" metalness={0.6} roughness={0.3} /></mesh></group>
      <group ref={blocks}>{spots.map((p, i) => <mesh key={i} material={i % 4 ? undefined : glow} position={[Math.cos(p.a) * 2.2, p.y, Math.sin(p.a) * 2.2]} rotation={[p.a, p.a, 0]}><boxGeometry args={[p.s, p.s, p.s]} />{i % 4 !== 0 && <meshStandardMaterial color="#4b7fc4" roughness={0.4} metalness={0.3} />}</mesh>)}</group>
    </>
  )
}

/** The guardian on the code checker. Its colour shows the result. */
export default function Guard3D({ mood }: { mood: Mood }) {
  return (
    <Stage camera={{ position: [0, 0.5, 7], fov: 40 }} label={`3D shield with a padlock: ${SAYS[mood]}`}>
      <ambientLight intensity={0.9} /><directionalLight position={[3, 5, 6]} intensity={2.8} /><directionalLight position={[-5, 2, -3]} intensity={1.6} color="#60a5fa" />
      <Model mood={mood} />
      <OrbitControls enablePan={false} enableZoom={false} minPolarAngle={0.9} maxPolarAngle={2} />
    </Stage>
  )
}
