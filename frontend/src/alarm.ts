import { useSyncExternalStore } from 'react'

// Sounds are made by the browser itself, so there are no audio files to load.
let ctx: AudioContext | undefined
const listeners = new Set<() => void>()
const isOn = () => localStorage.getItem('alarm') !== 'off'

export const useAlarmOn = () => useSyncExternalStore((f) => { listeners.add(f); return () => listeners.delete(f) }, isOn)
export function setAlarm(on: boolean) {
  localStorage.setItem('alarm', on ? 'on' : 'off')
  listeners.forEach((f) => f())
  if (on) sound('bug')
}

/** Browsers only allow sound after the first click or key press on the page. */
export function unlockSound() {
  ctx ??= new AudioContext()
  if (ctx.state === 'suspended') void ctx.resume()
}
addEventListener('pointerdown', unlockSound)
addEventListener('keydown', unlockSound)

/** threat: a two-tone siren. bug: two short beeps. */
export function sound(kind: 'threat' | 'bug') {
  if (!isOn() || !ctx || ctx.state !== 'running') return
  const notes = kind === 'threat' ? [880, 587, 880, 587, 880, 587] : [523, 392]
  const long = kind === 'threat' ? 0.24 : 0.13
  notes.forEach((hz, i) => {
    const osc = ctx!.createOscillator(), gain = ctx!.createGain(), at = ctx!.currentTime + i * long
    osc.type = kind === 'threat' ? 'square' : 'sine'
    osc.frequency.value = hz
    gain.gain.setValueAtTime(0.0001, at)
    gain.gain.exponentialRampToValueAtTime(kind === 'threat' ? 0.07 : 0.16, at + 0.02)
    gain.gain.exponentialRampToValueAtTime(0.0001, at + long * 0.95)
    osc.connect(gain).connect(ctx!.destination)
    osc.start(at); osc.stop(at + long)
  })
}
