"""Ephemeral framework fixtures. Only the owning job may supply sessions."""

from dataclasses import dataclass
import re
from urllib.parse import urlsplit

import httpx


@dataclass(frozen=True, repr=False)
class BrowserSession:
    """A temporary, origin-restricted cookie jar. Never serialize into job receipts."""

    records: tuple[dict, ...]
    bearer: str | None = None

    @classmethod
    def capture(cls, jar, bearer=None):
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
        return cls(tuple(items), bearer)


_live = {}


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
    _headers.pop(identifier, None)
    _live.pop(identifier, None)
