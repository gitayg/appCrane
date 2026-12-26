import { Router } from 'express';
import { requireAuth, requirePlatformAdmin } from '../middleware/auth.js';
import { logAudit } from '../middleware/audit.js';
import { AppError } from '../utils/errors.js';
import { activeBranding, brandingAdminView, publicBranding, saveBranding } from '../services/branding.js';

// The customer's name, logo and colour (services/branding.js).
//   GET /api/branding        what applies now; open, because the sign-in page
//                            asks before anyone has signed in
//   GET /api/branding/logo   the picture, open for the same reason
//   GET /api/branding/admin  the saved values and the licence state (platform admin)
//   PUT /api/branding        { name?, color?, logo? }, null clears (platform admin)

const router = Router();

router.get('/', (req, res) => {
  res.setHeader('Cache-Control', 'no-cache');
  res.json(publicBranding());
});

router.get('/logo', (req, res) => {
  const logo = activeBranding()?.logo;
  if (!logo) throw new AppError('No logo is set', 404, 'NOT_FOUND');
  res.setHeader('Content-Type', logo.type);
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Content-Security-Policy', "default-src 'none'; sandbox");
  res.setHeader('Cache-Control', 'public, max-age=3600');
  res.end(Buffer.from(logo.data, 'base64'));
});

router.get('/admin', requireAuth, requirePlatformAdmin, (req, res) => {
  res.json(brandingAdminView());
});

router.put('/', requireAuth, requirePlatformAdmin, (req, res) => {
  const changed = saveBranding(req.body);
  if (changed.length) {
    const v = brandingAdminView();
    logAudit(req.user.id, null, 'branding-update', { changed, name: v.name, color: v.color, has_logo: !!v.logo });
  }
  res.json(brandingAdminView());
});

export default router;
