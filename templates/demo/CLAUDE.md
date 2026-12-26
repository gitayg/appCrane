# __APP_NAME__: notes for coding agents

- Hosted on AppCrane as `__APP_SLUG__`. Change files with `appcrane_managed_patch` or
  `appcrane_push_to_managed_app`, then `appcrane_deploy` to `sandbox`.
- `server/app.js` holds the routes, `server/store.js` the file in `/data`, `public/` the page.
- Every request except `/api/health` must pass `verifyRequest` in `server/identity.js`. Never trust an
  `X-AppCrane-*` header without it. Approving needs `isAppAdmin`.
- Keep page links and API calls relative (`./api/...`): the app is served under a path.
- Run `npm test` before you deploy.
