import { useState, type FormEvent } from 'react'
import { api, setToken, type User } from '../api'
import { Card, Problem } from '../ui'

export default function Account({ user, done }: { user: User; done: (u: User) => void }) {
  const [error, setError] = useState('')
  const [saved, setSaved] = useState(false)
  const submit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault()
    const form = e.currentTarget
    const { confirm, ...f } = Object.fromEntries(new FormData(form)) as Record<string, string>
    setSaved(false)
    if (f.new !== confirm) return setError('The two new passwords do not match.')
    try {
      const r = await api<{ token: string; user: User }>('/auth/password', 'POST', f)
      setToken(r.token); setError(''); setSaved(true); form.reset()
      done(r.user)
    } catch (e) { setError((e as Error).message) }
  }
  return (
    <>
      {!user.must_change && <div className="title-row"><h1>Your account</h1></div>}
      <Card title={user.must_change ? 'Choose a new password' : 'Change password'} className="narrow">
        <p className="sub">{user.must_change ? 'You signed in with a temporary password. Replace it to continue.' : `${user.name}, ${user.email}, ${user.role}`}</p>
        <form className="stack" onSubmit={submit}>
          <label>{user.must_change ? 'Temporary password' : 'Current password'}<input name="current" type="password" autoComplete="current-password" required /></label>
          <label>New password<input name="new" type="password" autoComplete="new-password" minLength={10} placeholder="10 characters or more" required /></label>
          <label>Repeat new password<input name="confirm" type="password" autoComplete="new-password" required /></label>
          <Problem text={error} />
          {saved && <p className="notice" role="status">Password changed. Your other sessions were signed out.</p>}
          <button className="btn primary">Save password</button>
        </form>
      </Card>
    </>
  )
}
