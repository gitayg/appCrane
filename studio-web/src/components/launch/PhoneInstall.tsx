import { useEffect, useMemo } from 'react'
import qrcode from 'qrcode-generator'
import { Modal } from '../appManage/Modal'

function QrCode({ text }: { text: string }) {
  const { path, size } = useMemo(() => {
    const qr = qrcode(0, 'M')
    qr.addData(text)
    qr.make()
    const n = qr.getModuleCount()
    let d = ''
    for (let y = 0; y < n; y++) for (let x = 0; x < n; x++) if (qr.isDark(y, x)) d += `M${x + 4} ${y + 4}h1v1h-1z`
    return { path: d, size: n + 8 }
  }, [text])
  return (
    <svg className="qr" viewBox={`0 0 ${size} ${size}`} role="img" aria-label={`QR code for ${text}`} shapeRendering="crispEdges">
      <rect width={size} height={size} fill="#fff" /><path d={path} fill="#000" />
    </svg>
  )
}

/**
 * The page's manifest and touch icon are the app's while this dialog is open, so
 * "Add to Home Screen" adds the app, not AppCrane (server/routes/installApp.js).
 * iPhones take only a PNG touch icon, so it is drawn here.
 */
function useAppHead(slug: string, name: string) {
  useEffect(() => {
    const title = document.title
    const add = (rel: string, href: string) => {
      const l = document.createElement('link')
      l.rel = rel; l.href = href
      if (rel === 'manifest') l.crossOrigin = 'use-credentials'
      document.head.prepend(l)
      return l
    }
    const links = [add('manifest', `/launch/${slug}/app.webmanifest`)]
    document.title = name
    let gone = false
    const img = new Image()
    img.onload = () => {
      if (gone) return
      const c = document.createElement('canvas')
      c.width = c.height = 180
      const g = c.getContext('2d')
      if (!g) return
      g.fillStyle = '#fff'; g.fillRect(0, 0, 180, 180); g.drawImage(img, 0, 0, 180, 180)
      try { links.push(add('apple-touch-icon', c.toDataURL('image/png'))) } catch { /* the letter icon of the phone */ }
    }
    img.src = `/launch/${slug}/app-icon.svg`
    return () => { gone = true; links.forEach(l => l.remove()); document.title = title }
  }, [slug, name])
}

const onPhone = () => /iPhone|iPad|Android/i.test(navigator.userAgent) || (navigator.maxTouchPoints > 1 && /Macintosh/.test(navigator.userAgent))

export function PhoneInstallModal({ slug, name, onClose }: { slug: string; name: string; onClose: () => void }) {
  useAppHead(slug, name)
  const link = `${window.location.origin}/launch?install=${encodeURIComponent(slug)}`
  return (
    <Modal title={`Put ${name} on your phone`} onClose={onClose}>
      {!onPhone() && (
        <>
          <p>Scan this with your phone&rsquo;s camera, sign in, and follow the steps there.</p>
          <QrCode text={link} />
          <p className="am2-mono am2-small am2-dim" style={{ overflowWrap: 'anywhere' }}>{link}</p>
        </>
      )}
      <p><b>iPhone or iPad:</b> in Safari tap Share, then Add to Home Screen.</p>
      <p><b>Android:</b> in Chrome open the ⋮ menu, then tap Add to Home screen or Install app.</p>
      <p className="am2-small am2-dim">{name} then opens from its own icon, full screen. You may have to sign in once more the first time, and only people with access can open it.</p>
    </Modal>
  )
}
