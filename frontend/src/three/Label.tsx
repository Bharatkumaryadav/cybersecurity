import { useFrame, useThree } from '@react-three/fiber'
import { useLayoutEffect, useMemo, useRef } from 'react'
import * as THREE from 'three'

/** Text pinned to a 3D point. Plain DOM, because drei's Html can leave the first label of a page empty. */
export default function Label({ position, title, small = [], warn = '', front = false }: { position: [number, number, number]; title: string; small?: string[]; warn?: string; front?: boolean }) {
  const spot = useRef<THREE.Group>(null)
  const canvas = useThree((s) => s.gl.domElement)
  const el = useMemo(() => Object.assign(document.createElement('div'), { className: 'node-label pinned' }), [])
  const v = useMemo(() => new THREE.Vector3(), [])
  useLayoutEffect(() => {
    canvas.parentElement!.append(el)
    return () => el.remove()
  }, [canvas, el])
  useLayoutEffect(() => {
    const line = (tag: string, text: string) => Object.assign(document.createElement(tag), { textContent: text })
    el.replaceChildren(line('b', title), ...small.map((t) => line('small', t)), ...(warn ? [line('span', warn)] : []))
    el.style.zIndex = front ? '2' : '1'
  }, [el, title, small.join('\n'), warn, front])
  useFrame(({ camera, size }) => {
    spot.current!.getWorldPosition(v).project(camera)
    el.style.transform = `translate(${((v.x + 1) * size.width) / 2}px, ${((1 - v.y) * size.height) / 2}px) translate(-50%, -50%)`
  })
  return <group ref={spot} position={position} />
}
