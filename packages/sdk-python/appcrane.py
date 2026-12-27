"""AppCrane for Python apps: who is using the app, e-mail, chat messages, audit
events, tasks and platform connections. One file, no dependencies, Python 3.8+.

    from appcrane import current_user, send_email

Server code only: the token it uses must never reach a browser. The JavaScript
version is appcrane.js, and `crane dev` (crane-dev.mjs) answers all of it on
your computer.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

__version__ = "1.0.0"

_SIGNED = (
    "x-appcrane-user", "x-appcrane-user-id", "x-appcrane-user-email", "x-appcrane-user-name", "x-appcrane-user-role",
    "x-appcrane-app-role", "x-appcrane-is-admin", "x-appcrane-app-roles", "x-appcrane-auth-via",
)
_SIGNED_V3 = _SIGNED + ("x-appcrane-auth-time", "x-appcrane-auth-mfa")
_MAX_AGE_SEC = 300
_RANK = {"none": 0, "viewer": 1, "user": 2, "admin": 3, "owner": 4}


class AppCraneError(Exception):
    """What AppCrane or this file refused. `status` is an HTTP status, `code` a short word."""

    def __init__(self, message: str, status: int, code: str):
        super().__init__(message)
        self.status = status
        self.code = code


@dataclass(frozen=True)
class User:
    id: str
    email: str
    name: str
    role: str  # owner | admin | user | viewer: compare it with at_least()
    is_admin: bool
    roles: List[str] = field(default_factory=list)  # the roles your app defines for itself
    via: str = "session"  # session, app-key (a script) or view-as (an owner trying the sandbox as this person)
    viewed_by: Optional[str] = None  # the id of that owner
    auth_time: Optional[int] = None
    mfa: Optional[str] = None


def _headers(request: Any) -> Dict[str, str]:
    """A Flask, FastAPI/Starlette or Django request, or a plain mapping, as lowercase keys."""
    h = getattr(request, "headers", request)
    return {str(k).lower(): str(v) for k, v in h.items()}


def _sign(secret: str, version: str, ts: str, names, h: Dict[str, str]) -> str:
    text = "\n".join(["appcrane-identity-" + version, ts] + [f"{n}:{h.get(n, '')}" for n in names])
    mac = hmac.new(secret.encode(), text.encode(), hashlib.sha256).digest()
    return base64.urlsafe_b64encode(mac).rstrip(b"=").decode()


def current_user(request: Any, secret: Optional[str] = None, now: Optional[float] = None) -> Optional[User]:
    """The person behind this request, or None when AppCrane sent none (a health
    check, or a path without sign-in). Raises AppCraneError with status 401 when
    the headers are there but AppCrane did not sign them, or signed them more
    than five minutes ago."""
    h = _headers(request)
    v3 = h.get("x-appcrane-identity-sig-v3", "")
    sig = v3 or h.get("x-appcrane-identity-sig-v2", "")
    if not sig and not any(h.get(n) for n in _SIGNED if n != "x-appcrane-auth-via"):
        return None
    secret = os.environ.get("APPCRANE_IDENTITY_SECRET", "") if secret is None else secret
    if not secret:
        raise AppCraneError("APPCRANE_IDENTITY_SECRET is not set, so nobody can be verified. AppCrane sets it on deploy; on your computer use crane dev.", 500, "NOT_CONFIGURED")
    bad = AppCraneError("This request does not carry an identity AppCrane signed.", 401, "IDENTITY_INVALID")
    ts = h.get("x-appcrane-identity-ts", "")
    if not sig or not re.fullmatch(r"[0-9]{1,12}", ts):
        raise bad
    want = _sign(secret, "v3", ts, _SIGNED_V3, h) if v3 else _sign(secret, "v2", ts, _SIGNED, h)
    if not hmac.compare_digest(want.encode(), sig.encode()):
        raise bad
    age = int(time.time() if now is None else now) - int(ts)
    if age > _MAX_AGE_SEC or age < -60:
        raise AppCraneError("The signed identity is too old.", 401, "IDENTITY_EXPIRED")
    uid = h.get("x-appcrane-user-id", "")
    if not re.fullmatch(r"[0-9]+", uid):
        raise bad
    via = h.get("x-appcrane-auth-via") or "session"
    view = re.fullmatch(r"view-as:([0-9]+)", via)
    role = h.get("x-appcrane-app-role", "")
    auth_time = h.get("x-appcrane-auth-time", "")
    return User(
        id=uid,
        email=h.get("x-appcrane-user-email") or h.get("x-appcrane-user", ""),
        name=urllib.parse.unquote(h.get("x-appcrane-user-name", "")),
        role=role if role in _RANK else "none",
        is_admin=h.get("x-appcrane-is-admin") == "1",
        roles=[r.strip() for r in h.get("x-appcrane-app-roles", "").split(",") if r.strip()],
        via="view-as" if view else via,
        viewed_by=view.group(1) if view else None,
        auth_time=int(auth_time) if v3 and re.fullmatch(r"[0-9]+", auth_time) else None,
        mfa=(h.get("x-appcrane-auth-mfa") or "none") if v3 else None,
    )


def require_user(request: Any, **kw: Any) -> User:
    """The same, but raises 401 when there is nobody."""
    user = current_user(request, **kw)
    if user is None:
        raise AppCraneError("Sign in through AppCrane first.", 401, "NO_USER")
    return user


def at_least(user: Optional[User], role: str) -> bool:
    """at_least(user, "admin") is true for an admin and for an owner."""
    return user is not None and role in _RANK and _RANK.get(user.role, 0) >= _RANK[role]


# AppCrane is on the same machine: never through a proxy from the environment.
_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _request(method: str, path: str, data: Optional[bytes], headers: Dict[str, str]):
    base, token = os.environ.get("CRANE_INTERNAL_URL"), os.environ.get("APPCRANE_SERVICE_TOKEN")
    if not base or not token:
        raise AppCraneError("CRANE_INTERNAL_URL and APPCRANE_SERVICE_TOKEN are not set. AppCrane sets them on deploy; on your computer use crane dev.", 500, "NOT_CONFIGURED")
    return urllib.request.Request(base.rstrip("/") + path, data=data, method=method, headers={**headers, "X-AppCrane-Service-Token": token})


def _call(method: str, path: str, body: Any = None) -> Any:
    if isinstance(body, dict):
        body = {k: v for k, v in body.items() if v is not None}
    data = None if body is None else json.dumps(body).encode()
    req = _request(method, path, data, {"Content-Type": "application/json"} if data is not None else {})
    try:
        with _opener.open(req, timeout=30) as res:
            return json.loads(res.read() or b"null")
    except urllib.error.HTTPError as e:
        try:
            err = json.loads(e.read())["error"]
            message, code = err["message"], err.get("code", "FAILED")
        except Exception:
            message, code = f"AppCrane answered {e.code}", "FAILED"
        raise AppCraneError(message, e.code, code) from None


def send_email(to: str, subject: str, text: Optional[str] = None, html: Optional[str] = None, reply_to: Optional[str] = None,
               idempotency_key: Optional[str] = None, attachments: Optional[List[dict]] = None) -> dict:
    """`to` must be a user of this AppCrane."""
    return _call("POST", "/api/service/email", {"to": to, "subject": subject, "text": text, "html": html, "replyTo": reply_to,
                                                "idempotencyKey": idempotency_key, "attachments": attachments})


def send_chat(destination: str, text: str, title: Optional[str] = None) -> dict:
    """Post to a Slack or Teams destination the app's owner added in its settings."""
    return _call("POST", "/api/service/chat", {"destination": destination, "text": text, "title": title})


def audit(request: Any, action: str, targets: Optional[List[dict]] = None, metadata: Optional[dict] = None, context: Optional[dict] = None,
          actor: Optional[dict] = None, occurred_at: Optional[str] = None, idempotency_key: Optional[str] = None) -> dict:
    """Record what somebody did: audit(request, "invoice.paid", metadata={...}). Pass None as request when the app did it."""
    identity = None
    if request is not None:
        h = _headers(request)
        names = _SIGNED_V3 + ("x-appcrane-identity-ts", "x-appcrane-identity-sig-v2", "x-appcrane-identity-sig-v3")
        identity = {n: h[n] for n in names if h.get(n)} or None
    return _call("POST", "/api/service/audit/events", {"action": action, "targets": targets, "metadata": metadata, "context": context,
                                                       "actor": actor, "occurred_at": occurred_at, "idempotency_key": idempotency_key, "identity": identity})


def create_task(subject: str, **fields: Any) -> dict:
    """A task people see in their AppCrane list. Needs requester_email and
    assignee_email (members of the app); also body, url, due_date, external_ref."""
    return _call("POST", "/api/service/tasks", {"subject": subject, **fields})["task"]


def list_tasks(**query: Any) -> List[dict]:
    return _call("GET", "/api/service/tasks?" + urllib.parse.urlencode(query))["tasks"]


def set_task_status(task_id: str, status: str) -> dict:
    return _call("PATCH", "/api/service/tasks/" + urllib.parse.quote(task_id, safe=""), {"status": status})["task"]


def connection(name: str, path: str = "/", method: str = "GET", data: Optional[bytes] = None, headers: Optional[Dict[str, str]] = None, timeout: float = 30):
    """Call an outside API through a platform connection, e.g. connection("github", "/repos/acme/web/issues").
    Returns urllib's response; an HTTP error raises urllib.error.HTTPError."""
    path = path if path.startswith("/") else "/" + path
    req = _request(method, f"/api/service/connections/{urllib.parse.quote(name, safe='')}{path}", data, dict(headers or {}))
    return _opener.open(req, timeout=timeout)
