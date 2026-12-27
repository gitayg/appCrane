# crane dev

Runs an AppCrane app on your computer the way AppCrane runs it. One file, no dependencies, Node
20.12 or newer; the app itself can be in any language.

```bash
curl -fsSO https://your-appcrane.example.com/api/sdk/crane-dev.mjs
node crane-dev.mjs                  # the start command comes from deployhub.json
node crane-dev.mjs -- npm run dev   # or say it here
```

With the AppCrane CLI installed it is `crane dev`.

- The app gets the variables AppCrane sets (`PORT`, `CRANE_URL`, `CRANE_INTERNAL_URL`,
  `APPCRANE_SERVICE_TOKEN`, `APPCRANE_IDENTITY_SECRET`), plus those in `.env`.
- It opens at `http://localhost:5100/<app>/`, with that path removed before the app sees it, and with
  the signed `X-AppCrane-*` headers of the person you chose on the panel at `/_dev`.
- E-mails, chat messages, audit events and tasks are shown on the panel instead of being sent.
- Background workers run and are restarted. Scheduled jobs run when you press the button.

Not the same as on AppCrane: no container, no network rules, no platform connections and no managed
database (put a `DATABASE_URL` in `.env`), and `/data` is whatever your computer has there.
