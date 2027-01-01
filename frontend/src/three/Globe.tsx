import { OrbitControls } from '@react-three/drei'
import Label from './Label'
import { useFrame } from '@react-three/fiber'
import { geoEquirectangular, geoPath } from 'd3-geo'
import { useEffect, useMemo, useRef, useState } from 'react'
import * as THREE from 'three'
import { feature } from 'topojson-client'
import land from 'world-atlas/land-110m.json'
import type { Alert, Origin } from '../api'
import { riskColor } from '../ui'
import Stage, { calm } from './Stage'

const R = 2
const HQ = { lat: 40.4, lon: -3.7 }
const at = (lat: number, lon: number, r = R) => {
  const p = ((90 - lat) * Math.PI) / 180, t = ((lon + 180) * Math.PI) / 180
  return new THREE.Vector3(-r * Math.sin(p) * Math.cos(t), r * Math.cos(p), r * Math.sin(p) * Math.sin(t))
}

const VIEW = at(28, 12, 6.3).toArray() // start above Europe and Africa, where the arcs meet

function Land() {
  const geometry = useMemo(() => {
    const W = 720, H = 360
    const c = document.createElement('canvas')
    c.width = W; c.height = H
    const g = c.getContext('2d', { willReadFrequently: true })!
    const topo = land as any
    geoPath(geoEquirectangular().translate([W / 2, H / 2]).scale(W / (2 * Math.PI)), g)(feature(topo, topo.objects.land) as any)
    g.fill()
    const px = g.getImageData(0, 0, W, H).data, pos: number[] = []
    const N = 16000
    for (let i = 0; i < N; i++) { // evenly spread points, kept only where there is land
      const lat = (Math.asin(1 - (2 * (i + 0.5)) / N) * 180) / Math.PI
      const lon = ((i * 137.50776405) % 360) - 180
      const X = Math.floor(((lon + 180) / 360) * W), Y = Math.floor(((90 - lat) / 180) * H)
      if (px[(Y * W + X) * 4 + 3] > 100) pos.push(...at(lat, lon, R * 1.003).toArray())
    }
    return new THREE.BufferGeometry().setAttribute('position', new THREE.Float32BufferAttribute(pos, 3))
  }, [])
  return <points geometry={geometry}><pointsMaterial color="#8fb4e8" size={0.022} sizeAttenuation transparent opacity={0.9} /></points>
}

function Arc({ o, delay }: { o: { lat: number; lon: number; color: string }; delay: number }) {
  const head = useRef<THREE.Mesh>(null)
  const { curve, tube } = useMemo(() => {
    const a = at(o.lat, o.lon), b = at(HQ.lat, HQ.lon)
    const lift = R + a.distanceTo(b) * 0.38
    const m1 = a.clone().lerp(b, 0.3).setLength(lift), m2 = a.clone().lerp(b, 0.7).setLength(lift)
    const curve = new THREE.CubicBezierCurve3(a, m1, m2, b)
    return { curve, tube: new THREE.TubeGeometry(curve, 48, 0.007, 6) }
  }, [o.lat, o.lon])
  useEffect(() => () => tube.dispose(), [tube])
  useFrame(({ clock }) => { curve.getPoint(calm ? 0.6 : (clock.elapsedTime * 0.35 + delay) % 1, head.current!.position) })
  return (
    <group>
      <mesh geometry={tube}><meshBasicMaterial color={o.color} transparent opacity={0.45} /></mesh>
      <mesh ref={head}><sphereGeometry args={[0.032, 12, 12]} /><meshBasicMaterial color="#fff7ed" /></mesh>
    </group>
  )
}

function Pin({ o, max }: { o: Origin; max: number }) {
  const [on, setOn] = useState(false)
  const h = 0.1 + 0.5 * (o.n / max)
  const { pos, rot } = useMemo(() => {
    const dir = at(o.lat, o.lon).normalize()
    return { pos: dir.clone().multiplyScalar(R + h / 2), rot: new THREE.Quaternion().setFromUnitVectors(new THREE.Vector3(0, 1, 0), dir) }
  }, [o.lat, o.lon, h])
  return (
    <group position={pos} quaternion={rot}>
      <mesh onPointerOver={(e) => { e.stopPropagation(); setOn(true) }} onPointerOut={() => setOn(false)}>
        <cylinderGeometry args={[0.09, 0.09, h + 0.1]} /><meshBasicMaterial transparent opacity={0} depthWrite={false} />
      </mesh>
      <mesh><cylinderGeometry args={[0.025, 0.025, h, 10]} /><meshStandardMaterial color={riskColor(o.score)} emissive={riskColor(o.score)} emissiveIntensity={0.6} /></mesh>
      {on && <Label position={[0, h / 2 + 0.15, 0]} front title={`${o.city}: ${o.n} alerts, worst risk ${o.score}`} />}
    </group>
  )
}

export default function Globe({ origins, recent }: { origins: Origin[]; recent: Alert[] }) {
  const max = Math.max(1, ...origins.map((o) => o.n))
  const arcs = [...new Map(recent.filter((a) => a.lat !== null).map((a) => [a.city, { lat: a.lat!, lon: a.lon!, color: riskColor(a.score) }]))]
  return (
    <Stage camera={{ position: VIEW, fov: 42 }} label={`Globe of simulated attack origins. Most alerts: ${origins.slice(0, 3).map((o) => `${o.city} ${o.n}`).join(', ')}.`}>
      <ambientLight intensity={1.5} /><directionalLight position={[4, 5, 5]} intensity={2.2} />
      <mesh><sphereGeometry args={[R * 0.995, 64, 64]} /><meshStandardMaterial color="#14233f" roughness={0.75} metalness={0.2} /></mesh>
      <mesh scale={1.14}><sphereGeometry args={[R, 48, 48]} />
        <shaderMaterial transparent side={THREE.BackSide} depthWrite={false} blending={THREE.AdditiveBlending}
          vertexShader="varying vec3 n; varying vec3 v; void main(){ vec4 p = modelViewMatrix*vec4(position,1.); n = normalize(normalMatrix*normal); v = normalize(-p.xyz); gl_Position = projectionMatrix*p; }"
          fragmentShader="varying vec3 n; varying vec3 v; void main(){ float f = pow(max(0., dot(-n, v)) * 2.0, 2.4); gl_FragColor = vec4(.25,.5,1., f * .5); }" />
      </mesh>
      <Land />
      {origins.map((o) => <Pin key={o.city} o={o} max={max} />)}
      {arcs.map(([city, o], i) => <Arc key={city} o={o} delay={i * 0.17} />)}
      <mesh position={at(HQ.lat, HQ.lon, R * 1.01)}><sphereGeometry args={[0.055, 16, 16]} /><meshBasicMaterial color="#34d399" /></mesh>
      <OrbitControls enablePan={false} enableZoom={false} autoRotate={!calm} autoRotateSpeed={0.5} />
    </Stage>
  )
}
