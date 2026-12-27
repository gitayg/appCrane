# appcrane (JavaScript)

Helpers for the server side of an app hosted on [AppCrane](https://appcrane.dev). One file, no
dependencies, Node 18 or newer.

```bash
curl -fsSO https://your-appcrane.example.com/api/sdk/appcrane.js   # then commit it
```

```js
import { currentUser, requireUser, atLeast, sendEmail, sendChat, audit, tasks, connection } from './appcrane.js'

app.get('/api/reports', async (req, res) => {
  const user = requireUser(req)                       // checked against AppCrane's signature
  if (!atLeast(user, 'admin')) return res.sendStatus(403)
  await audit(req, 'report.opened', { targets: [{ type: 'report', id: '42' }] })
  await sendEmail({ to: user.email, subject: 'Your report', text: 'It is ready.' })
  res.json({ hello: user.name })
})
```

It works with Express, plain Node, and Fetch requests (Next.js route handlers, Hono). Everything it
refuses is an `AppCraneError` with `status` and `code`. The same in Python: `packages/sdk-python`.
On your computer, `crane dev` (`packages/dev`) answers all of these calls.
