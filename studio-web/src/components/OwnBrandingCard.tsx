import { useEffect, useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import { adminApi } from '../adminApi'
import { refreshBranding } from '../lib/branding'
import { LICENCE_CONTACT_URL, PRO_CARD_PATH } from './pro/appsLimit'

type View = {
  name: string | null; color: string | null; accent: { light: string; dark: string } | null; logo: string | null
  licensed: boolean; notice: string | null; contact_url?: string
}
const MAX_LOGO = 200 * 1024
const HEX = /^#[0-9a-f]{6}$/i
const dim = { color: 'var(--dim)', fontSize: '.8rem' } as const
const field = { display: 'block', marginTop: 12, fontSize: '.85rem' } as const

/** Settings > Branding: the company's name, logo and colour on sign-in, the dashboard and e-mails (/api/branding). */
export function OwnBrandingCard() {
  const [view, setView] = useState<View | null>(null)
  const [name, setName] = useState('')
  const [color, setColor] = useState('')
  const [logo, setLogo] = useState<string | null>(null)
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null)
  const [busy, setBusy] = useState(false)
  const file = useRef<HTMLInputElement>(null)

  function show(v: View) { setView(v); setName(v.name || ''); setColor(v.color || ''); setLogo(v.logo) }
  useEffect(() => { adminApi.get<View>('/api/branding/admin').then(show).catch(e => setMsg({ ok: false, text: e instanceof Error ? e.message : 'Could not load' })) }, [])

  function pick(e: React.ChangeEvent<HTMLInputElement>) {
    const f = e.target.files?.[0]
    e.target.value = ''
    if (!f) return
    if (!['image/png', 'image/jpeg'].includes(f.type)) return setMsg({ ok: false, text: 'Choose a PNG or JPEG picture.' })
    if (f.size > MAX_LOGO) return setMsg({ ok: false, text: `The logo is ${Math.ceil(f.size / 1024)} KB; use one of at most 200 KB.` })
    const r = new FileReader()
    r.onload = () => { setLogo(String(r.result)); setMsg(null) }
    r.readAsDataURL(f)
  }

  async function save() {
    setBusy(true); setMsg(null)
    try {
      show(await adminApi.put<View>('/api/branding', { name: name.trim() || null, color: color.trim() || null, logo }))
      await refreshBranding()
      setMsg({ ok: true, text: 'Saved. Everyone sees it the next time they load a page.' })
    } catch (e) { setMsg({ ok: false, text: e instanceof Error ? e.message : 'Not saved' }) } finally { setBusy(false) }
  }

  if (!view) return msg ? <div className="setting-card"><h3>Your branding</h3><p style={{ color: 'var(--red)' }}>{msg.text}</p></div> : null
  const dirty = (name.trim() || null) !== view.name || (color.trim().toLowerCase() || null) !== view.color || logo !== view.logo
  const badColor = !!color.trim() && !HEX.test(color.trim())
  const moved = view.accent && view.color && color.trim().toLowerCase() === view.color
    && (view.accent.light.toLowerCase() !== view.color || view.accent.dark.toLowerCase() !== view.color)
  return (
    <div className="setting-card">
      <h3>Your branding</h3>
      <p>Your company's name, logo and colour on the sign-in page, the dashboard and AppCrane's e-mails.</p>
      {!view.licensed && (
        <div role="note" style={{ border: '1px solid rgba(249,115,22,.4)', background: 'rgba(249,115,22,.08)', borderRadius: 6, padding: 12, fontSize: '.85rem', lineHeight: 1.5 }}>
          {view.notice}
          <div style={{ display: 'flex', gap: 12, marginTop: 8, flexWrap: 'wrap' }}>
            <Link to={PRO_CARD_PATH}>Add a licence or start a 30-day trial</Link>
            <a href={view.contact_url && /^https:\/\//.test(view.contact_url) ? view.contact_url : LICENCE_CONTACT_URL} target="_blank" rel="noopener noreferrer">Request a licence</a>
          </div>
        </div>
      )}
      <label style={field}>Name
        <input className="am-input" style={{ display: 'block', width: '100%', maxWidth: 320, marginTop: 4 }} maxLength={40} placeholder="AppCrane" value={name} onChange={e => setName(e.target.value)} />
      </label>
      <div style={field}>Logo
        <div style={{ display: 'flex', gap: 10, alignItems: 'center', marginTop: 4, flexWrap: 'wrap' }}>
          {logo && <img src={logo} alt="Your logo" style={{ maxHeight: 40, maxWidth: 160, objectFit: 'contain' }} />}
          <input ref={file} type="file" accept="image/png,image/jpeg" style={{ display: 'none' }} onChange={pick} aria-label="Logo file" />
          <button type="button" className="btn btn-sm" onClick={() => file.current?.click()}>{logo ? 'Change' : 'Choose a picture'}</button>
          {logo && <button type="button" className="btn btn-sm btn-dim" onClick={() => setLogo(null)}>Remove</button>}
        </div>
        <span style={dim}>PNG or JPEG, up to 200 KB. A transparent background suits both themes. E-mails show the name, not the logo.</span>
      </div>
      <div style={field}>
        <label htmlFor="brand-color">Colour</label>
        <div style={{ display: 'flex', gap: 8, alignItems: 'center', marginTop: 4, flexWrap: 'wrap' }}>
          <input type="color" aria-label="Pick a colour" value={HEX.test(color.trim()) ? color.trim() : '#3b82f6'} onChange={e => setColor(e.target.value)} style={{ width: 40, height: 32, padding: 2 }} />
          <input id="brand-color" className="am-input" style={{ width: 110, fontFamily: 'monospace' }} maxLength={7} placeholder="#3b82f6" value={color} onChange={e => setColor(e.target.value)} />
          {color && <button type="button" className="btn btn-sm btn-dim" onClick={() => setColor('')}>Clear</button>}
        </div>
        {badColor && <span style={{ color: 'var(--red)', fontSize: '.8rem' }}>Write the colour like #1a73e8.</span>}
        {moved && view.accent && <span style={dim}>Used as {view.accent.light} on light and {view.accent.dark} on dark, so text stays readable.</span>}
      </div>
      <div className="save-row">
        <button className="btn btn-accent" disabled={busy || !dirty || badColor} onClick={save}>Save branding</button>
        {msg && <span role="status" style={{ color: msg.ok ? 'var(--green-text)' : 'var(--red)', fontSize: '.85rem' }}>{msg.text}</span>}
      </div>
    </div>
  )
}
