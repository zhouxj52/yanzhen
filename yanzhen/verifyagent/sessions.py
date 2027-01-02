"""Ephemeral framework fixtures. Only the owning job may supply sessions."""

from dataclasses import dataclass
import re
from urllib.parse import urlsplit

import httpx


BROWSER_TOKEN = r"(?i)(?:access[_-]?|auth[_-]?)?token"


@dataclass(frozen=True, repr=False)
class BrowserSession:
    """A temporary, origin-restricted cookie jar. Never serialize into job receipts."""

    records: tuple[dict, ...]
    bearer: str | None = None
    storage_binding: tuple[str, str] | None = None

    def browser_state(self, origin):
        if not self.storage_binding:
            return None
        if self.storage_binding[0] != origin or not self.bearer:
            raise ValueError("临时浏览器身份不属于本次部署")
        return {
            "cookies": [],
            "origins": [{
                "origin": origin,
                "localStorage": [{"name": self.storage_binding[1], "value": self.bearer[7:]}],
            }],
        }

    @classmethod
    def capture(cls, jar, bearer=None, *, storage_binding=None):
        items = []
        for cookie in jar:
            if (
                cookie.get("domain") != "127.0.0.1"
                or cookie.get("secure")
                or not re.fullmatch(r"/[A-Za-z0-9_/.-]*", cookie.get("path", ""))
                or not re.fullmatch(r"[A-Za-z0-9_.-]+", cookie.get("name", ""))
                or not cookie.get("value")
                or not cookie["value"].isascii()
                or any(
                    ord(ch) < 33 or ord(ch) > 126 or ch == ";" for ch in cookie["value"]
                )
            ):
                continue
            items.append(
                {
                    k: cookie[k]
                    for k in (
                        "domain",
                        "name",
                        "value",
                        "path",
                        "sameSite",
                        "httpOnly",
                        "secure",
                        "expires",
                    )
                    if k in cookie
                }
            )
        if bearer is not None and not re.fullmatch(r"Bearer [a-zA-Z0-9_.~-]+", bearer):
            raise ValueError("未认可的临时会话格式")
        if storage_binding is not None and (
            not bearer or not isinstance(storage_binding, tuple) or len(storage_binding) != 2
            or not re.fullmatch(r"http://127\.0\.0\.1:[1-9][0-9]{0,4}", storage_binding[0])
            or not re.fullmatch(BROWSER_TOKEN, storage_binding[1])
        ):
            raise ValueError("本机浏览器会话来源或用途不明确")
        return cls(tuple(items), bearer, storage_binding)


_live = {}
# The task owner and the browser each consult a separate binding. A verified
# renewal must advance both, without accepting arbitrary changes by either.
_owners = {}


_headers = {}


def bind(target, sessions, headers=None):
    from .projects import MANAGED_ORIGINS

    if not sessions:
        return
    if (
        target.id in _live
        or target.base_url.rstrip("/") not in MANAGED_ORIGINS
        or set(target.identities) != set(sessions)
        or urlsplit(target.base_url).hostname != "127.0.0.1"
    ):
        raise ValueError("身份必须属于本次临时实例")
    for session in sessions.values():
        if isinstance(session, BrowserSession):
            session.browser_state(target.base_url.rstrip("/"))
    if headers:
        _headers[target.id] = {
            actor: {
                k: v
                for k, v in row.items()
                if k in ("X-WP-Nonce", "X-CSRFToken")
                and isinstance(v, str)
                and re.fullmatch(r"[A-Za-z0-9._-]+", v)
            }
            for actor, row in headers.items()
            if actor in sessions
        }
    _owners[target.id] = sessions
    _live[target.id] = (
        target.base_url,
        {
            k: (
                v
                if isinstance(v, BrowserSession)
                else dict(v)
                if isinstance(v, dict)
                else dict([v])
            )
            for k, v in sessions.items()
        },
    )


def _session(target, actor):
    if actor == "anonymous":
        return {}
    if target.id not in _live:
        if (
            actor in target.identities
            and not target.identities[actor].header_env
            and target.name == "临时隔离部署"
        ):
            raise ValueError("临时身份已过期")
        return {}
    base, roles = _live[target.id]
    if base != target.base_url or actor not in roles or actor not in target.identities:
        raise ValueError("测试会话与身份不匹配")
    return roles[actor]


def cookies(target, actor):
    row = _session(target, actor)
    if not isinstance(row, BrowserSession):
        return dict(row)
    jar = httpx.Cookies()
    for item in row.records:
        jar.set(item["name"], item["value"], domain=item["domain"], path=item["path"])
    return jar


def browser_state(target, actor):
    session = _session(target, actor)
    if isinstance(session, BrowserSession):
        return session.browser_state(target.base_url.rstrip("/"))


def browser_cookies(target, actor):
    row = _session(target, actor)
    if isinstance(row, BrowserSession):
        return [dict(item) for item in row.records]
    return [
        dict(name=name, value=value, url=target.base_url, httpOnly=True, sameSite="Lax")
        for name, value in row.items()
    ]


def scoped_api_auth(target, actor):
    session = _session(target, actor)
    if isinstance(session, BrowserSession) and session.bearer:
        return {"Authorization": session.bearer}
    return {}


def api_headers(target, actor):
    if cookies(target, actor):
        return dict(_headers.get(target.id, {}).get(actor, {}))
    return {}


def expire(identifier):
    _owners.pop(identifier,None)
    _headers.pop(identifier, None)
    _live.pop(identifier, None)


def rotate_browser_session(target, actor, previous, current, changed):
    """Adopt replacements for an existing cookie from this member's renewed session.

    Only the session in the current job is updated. The sealed registration
    and independent API credential stay unchanged. No value is journalled.
    """
    from .projects import MANAGED_ORIGINS

    old = _session(target, actor)
    if (
        actor != "member"
        or not isinstance(old, BrowserSession)
        or target.base_url.rstrip("/") not in MANAGED_ORIGINS
        or list(old.records) != previous
    ):
        return False
    safe = BrowserSession.capture(current)
    output = []
    for source in old.records:
        matches = [
            item for item in safe.records
            if item["name"] == source["name"] and item["path"] == source["path"]
            and item["domain"] == source["domain"] and item.get("httpOnly") is True
            and source.get("httpOnly") is True
            and item.get("sameSite") == source.get("sameSite")
            and (item["name"], item["value"]) in changed
        ]
        output.append(matches[0] if len(matches) == 1 else source)
    if tuple(output) == old.records:
        return False
    owner = _owners.get(target.id)
    if type(owner) is not dict or owner.get(actor) is not old:
        return False
    replacement = BrowserSession(tuple(output), old.bearer, old.storage_binding)
    owner[actor] = replacement
    _live[target.id][1][actor] = replacement
    return True


def bound_member(target):
    """The job and the session registry must still share this exact identity."""
    from .projects import MANAGED_ORIGINS

    if target.base_url.rstrip("/") not in MANAGED_ORIGINS or target.namespace_header:
        return None
    owner = _owners.get(target.id)
    if type(owner) is not dict or not isinstance(owner.get("member"), BrowserSession):
        return None
    current = _session(target, "member")
    return current if current is owner["member"] else None


def advance_member(target, prior, bearer):
    """Compare-and-swap only. No change to identity, cookies or browser storage."""
    if (not prior or prior is not bound_member(target) or prior.storage_binding
            or not prior.bearer or not re.fullmatch(r"Bearer [a-zA-Z0-9_.~-]+", bearer)):
        return False
    replacement = BrowserSession(prior.records, bearer)
    _owners[target.id]["member"] = replacement
    _live[target.id][1]["member"] = replacement
    return True
