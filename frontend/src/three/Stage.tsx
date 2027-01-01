import { Canvas } from '@react-three/fiber'
import { Component, useEffect, useRef, useState, type ReactNode } from 'react'

class Guard extends Component<{ children: ReactNode }, { failed: boolean }> {
  state = { failed: false }
  static getDerivedStateFromError() { return { failed: true } }
  render() { return this.state.failed ? <p className="empty">3D view needs WebGL, which this browser has turned off.</p> : this.props.children }
}
export const calm = matchMedia('(prefers-reduced-motion: reduce)').matches

/** Canvas that stops rendering while scrolled out of view. */
export default function Stage({ children, camera, label }: { children: ReactNode; camera: { position: [number, number, number]; fov: number }; label: string }) {
  const ref = useRef<HTMLDivElement>(null)
  const [seen, setSeen] = useState(true)
  useEffect(() => {
    const o = new IntersectionObserver(([e]) => setSeen(e.isIntersecting))
    o.observe(ref.current!)
    return () => o.disconnect()
  }, [])
  return (
    <div ref={ref} className="stage" role="img" aria-label={label}>
      <Guard><Canvas dpr={[1, 2]} camera={camera} frameloop={seen ? 'always' : 'never'}>{children}</Canvas></Guard>
    </div>
  )
}
