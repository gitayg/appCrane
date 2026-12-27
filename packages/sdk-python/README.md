# appcrane (Python)

Helpers for the server side of an app hosted on [AppCrane](https://appcrane.dev). One file, no
dependencies, Python 3.8 or newer.

```bash
curl -fsSO https://your-appcrane.example.com/api/sdk/appcrane.py   # then commit it
```

```python
from appcrane import require_user, at_least, send_email, audit

@app.get("/api/reports")
def reports():
    user = require_user(request)            # checked against AppCrane's signature
    if not at_least(user, "admin"):
        abort(403)
    audit(request, "report.opened", targets=[{"type": "report", "id": "42"}])
    send_email(user.email, "Your report", text="It is ready.")
    return {"hello": user.name}
```

It works with Flask, FastAPI and Django requests. The calls block; in an `async def` route use
`asyncio.to_thread(send_email, ...)`. Everything it refuses is an `AppCraneError` with `status` and
`code`. The same in JavaScript: `packages/sdk`.
