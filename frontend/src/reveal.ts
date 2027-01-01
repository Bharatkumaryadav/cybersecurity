import { useEffect } from 'react'

const WHAT = '.card, .stats > div, .checks > div, .tools > *, .issues > li, .title-row'

/** Cards rise into place, tilted in 3D, the first time they scroll into view.
 *  Nothing is hidden by CSS, so if this never runs the page is simply still. */
export function useReveal() {
  useEffect(() => {
    if (matchMedia('(prefers-reduced-motion: reduce)').matches) return
    const known = new WeakSet<Element>()
    let lastY = scrollY, up = false, frame = 0
    const onScroll = () => { up = scrollY < lastY; lastY = scrollY }
    const seen = new IntersectionObserver((entries) => {
      entries.filter((e) => e.isIntersecting).forEach((e, i) => {
        seen.unobserve(e.target)
        const big = e.target.matches('.card'), from = (up ? -1 : 1) * (big ? 56 : 26)
        e.target.animate([
          { opacity: 0, transform: `perspective(1100px) translateY(${from}px) rotateX(${big ? (up ? 9 : -9) : 0}deg) scale(${big ? 0.96 : 0.98})` },
          { opacity: 1, offset: 0.6 },
          { opacity: 1, transform: 'perspective(1100px) translateY(0) rotateX(0deg) scale(1)' },
        ], { duration: big ? 720 : 480, delay: Math.min(i * 65, 390), easing: 'cubic-bezier(.2,.8,.25,1)', fill: 'backwards' })
      })
    }, { rootMargin: '0px 0px -4% 0px' })
    const find = () => {
      frame = 0
      document.querySelectorAll(WHAT).forEach((el) => { if (!known.has(el)) { known.add(el); seen.observe(el) } })
    }
    const changes = new MutationObserver(() => { frame ||= requestAnimationFrame(find) })
    changes.observe(document.querySelector('.panel')!, { childList: true, subtree: true })
    addEventListener('scroll', onScroll, { passive: true })
    find()
    return () => { seen.disconnect(); changes.disconnect(); removeEventListener('scroll', onScroll); cancelAnimationFrame(frame) }
  }, [])
}
