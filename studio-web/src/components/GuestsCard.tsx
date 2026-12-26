import { useEffect, useState } from 'react'
import { adminApi } from '../adminApi'
import { showDay } from '../utils/endDate'
import { TableScroll } from './TableScroll'

type Guest = { id: number; name: string; email: string; active: boolean; last_login_at: string | null; apps: { slug: string; name: string; ends_at: string | null; set_by: string | null }[] }
type Policy = 'off' | 'platform_admins' | 'app_owners'
type Resp = { policy: Policy; mail_ready: boolean; guests: Guest[] }
const LABEL: Record<Policy, string> = { off: 'Nobody (guests off)', platform_admins: 'Platform admins', app_owners: 'Platform admins and app owners' }
const text = (e: unknown) => (e instanceof Error ? e.message : 'Request failed')

/** Users page: everyone from outside the company, their apps and dates, and who may invite them (/api/guest-access). */
export function GuestsCard() {
  const [d, setD] = useState<Resp | null>(null)
  const [msg, setMsg] = useState('')
  const load = () => adminApi.get<Resp>('/api/guest-access').then(setD).catch(e => setMsg(text(e)))
  useEffect(() => { void load() }, [])

  async function run(fn: () => Promise<unknown>) {
    setMsg('')
    try { await fn() } catch (e) { setMsg(text(e)) }
    await load()
  }
  function policy(p: Policy) {
    if (p === 'off' && d?.guests.length && !confirm('Turn guests off? Every guest is signed out and cannot sign in again until you turn it back on.')) return
    void run(() => adminApi.put('/api/guest-access/policy', { policy: p }))
  }

  if (!d) return msg ? <p style={{ color: 'var(--red)' }}>Guests: {msg}</p> : null
  return (
    <section style={{ margin: '24px 0' }} aria-labelledby="guests-h">
      <h2 id="guests-h">Guests</h2>
      <p style={{ color: 'var(--dim)', fontSize: '.88rem', maxWidth: 720 }}>
        People from outside the company. A guest signs in with an e-mailed code, opens only the apps they were invited to, and loses access on a date.
        Invite one from an app: Manage app, then Access.
      </p>
      <label style={{ display: 'flex', gap: 8, alignItems: 'center', margin: '10px 0', fontSize: '.9rem' }}>Who can invite guests
        <select value={d.policy} onChange={e => policy(e.target.value as Policy)}>
          {(Object.keys(LABEL) as Policy[]).map(p => <option key={p} value={p}>{LABEL[p]}</option>)}
        </select>
      </label>
      {!d.mail_ready && <p role="note" style={{ color: 'var(--yellow)', fontSize: '.88rem' }}>This server has no outgoing mail set up, so a guest could not get their code. Set it up in Settings, Mail &amp; Teams.</p>}
      {msg && <p role="alert" style={{ color: 'var(--red)', fontSize: '.88rem' }}>{msg}</p>}
      {d.guests.length > 0 && (
        <TableScroll>
          <table>
            <thead><tr><th>Guest</th><th>Apps</th><th>Last sign-in</th><th></th></tr></thead>
            <tbody>
              {d.guests.map(g => (
                <tr key={g.id}>
                  <td>{g.name}<div style={{ color: 'var(--dim)', fontSize: '.82rem' }}>{g.email}</div></td>
                  <td>{g.apps.length === 0 ? <span style={{ color: 'var(--dim)' }}>None, access ended</span> : g.apps.map(a => (
                    <div key={a.slug}><a href={`/app?slug=${encodeURIComponent(a.slug)}&tab=access`}>{a.name}</a>{a.ends_at && <span style={{ color: 'var(--dim)', fontSize: '.82rem' }}> until {showDay(a.ends_at)}{a.set_by ? `, set by ${a.set_by}` : ''}</span>}</div>
                  ))}</td>
                  <td>{g.last_login_at ? showDay(g.last_login_at) : 'Never'}</td>
                  <td style={{ whiteSpace: 'nowrap' }}>
                    <button className="btn btn-xs" title="They joined the company: an ordinary account from now on" onClick={() => { if (confirm(`Make ${g.name} a member? They become an ordinary user of AppCrane and sign in like everyone else.`)) void run(() => adminApi.post(`/api/guest-access/guests/${g.id}/make-member`, {})) }}>Make member</button>{' '}
                    <button className="btn btn-xs btn-red" onClick={() => { if (confirm(`Delete ${g.name}? Their access ends now.`)) void run(() => adminApi.del(`/api/users/${g.id}`)) }}>Delete</button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </TableScroll>
      )}
    </section>
  )
}
