"""Narrow transport bridge for isolated web exploration. No writes, no verdicts."""

import hashlib
import re
from urllib.parse import urlsplit

# Parse only the literal, unambiguous subset of proto declarations. Reject
# commented-out options, nested bodies, multiple bindings and streaming RPCs.
_TOKEN = re.compile(
    r'//[^\n]*|/\*.*?\*/|"(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\'|[a-zA-Z_]\w*|[^\s]',
    re.S | re.ASCII,
)
_NAME = re.compile(r"[A-Za-z_]\w*", re.ASCII)
_GET = re.compile(r'option\(google\.api\.http\)=\{get:"(/[-/\w.{}*=]+)"\};', re.ASCII)
_METHOD = re.compile(r"(?:Get|List|BatchGet)[A-Z][A-Za-z0-9]*")
_FORBIDDEN = re.compile(
    "password|token|credential|secret|payment|delete|reset|download|export|logout|signout|key|invite|impersonate",
    re.I,
)


def operations(text, *, bound=False):
    parts = [m[0] for m in _TOKEN.finditer(text) if not m[0].startswith(("//", "/*"))]
    if any(t in ('"', "'", "/") for t in parts):
        return
    package = ""
    stack = []
    service = None
    for index, token in enumerate(parts):
        if not stack and token == "package":
            end = parts.index(";", index)
            package = "".join(parts[index + 1 : end])
            if not all(_NAME.fullmatch(x) for x in package.split(".")):
                return
        if token == "{":
            if (
                not stack
                and package
                and index >= 2
                and parts[index - 2] == "service"
                and _NAME.fullmatch(parts[index - 1])
            ):
                service = package + "." + parts[index - 1]
            stack.append(index)
        elif token == "}":
            start = stack.pop()
            if not stack:
                service = None
            elif len(stack) == 1 and service:
                prefix = (
                    "".join(parts[stack[-1] + 1 : start]).split("}")[-1].split(";")[-1]
                )
                name = re.fullmatch(
                    r"rpc(\w+)\([.\w]+\)returns\([.\w]+\)", prefix, re.ASCII
                )
                if (
                    not name
                    or not _METHOD.fullmatch(name[1])
                    or "stream" in parts[stack[-1] + 1 : start][-12:]
                ):
                    continue
                path = "/" + service + "/" + name[1]
                body = "".join(parts[start + 1 : index])
                http = _GET.search(body)
                if (
                    bound
                    and not http
                    and body.count("google.api.http") == 1
                    and "additional_bindings" not in body
                ):
                    read = re.search(
                        r'option\(google\.api\.http\)=\{get:"(/[-/\w.{}*=]+:[a-zA-Z]\w*)"\};',
                        body,
                        re.ASCII,
                    )
                    batch = (
                        re.search(
                            r'option\(google\.api\.http\)=\{post:"(/[-/\w.{}*=]+:batchGet)"body:"\*"\};',
                            body,
                            re.ASCII,
                        )
                        if name[1].startswith("BatchGet")
                        else None
                    )
                    if read and not re.fullmatch(
                        r"(?:get|list)[A-Z]\w*", read[1].split(":")[-1]
                    ):
                        read = None
                    match = read or batch
                    if (
                        match
                        and not _FORBIDDEN.search(path + match[1])
                        and ".." not in match[1]
                    ):
                        yield path, match[1]
                if (
                    http
                    and body.count("google.api.http") == 1
                    and not _FORBIDDEN.search(path + http[1])
                    and ".." not in http[1]
                    and "additional_bindings" not in body
                ):
                    yield path, http[1]
    if stack:
        raise ValueError("incomplete schema")


# BEGIN OBSERVED TRANSPORT
def transport_signature(media, body):
    return hashlib.sha256(media.encode("ascii") + b"\x00" + body).hexdigest()


def observed_actor(automation):
    env = automation.get("environment") or {}
    setup = env.get("onboarding") or {}
    if (
        env.get("environment") != "isolated"
        or setup.get("state") != "verified"
        or setup.get("actor") != "member"
    ):
        return None
    return "member"


def personal_alias(alias):
    """A declared, non-mutating List below the current principal only."""
    return re.fullmatch(
        r"(/api/(?:v[0-9]+/)?)\{[a-z_]+=(users|members|accounts)/\*\}/([a-zA-Z][a-zA-Z0-9_-]*)",
        alias,
    )


def verified_scope(automation, path, alias):
    # New receipts are optional. Absence keeps the exact old replay semantics.
    rec = automation.get("personal_reads", {}).get(path)
    match = personal_alias(alias)
    if not match or not rec or not path.rsplit("/", 1)[-1].startswith("List"):
        return False
    setup = automation["environment"]["onboarding"]
    get = {
        v.get("path")
        for v in automation["discovery"].get("operations", [])
        if v.get("method") == "GET"
    }
    declared = match[1] + match[2] + "/{" + match[2][:-1] + "}/" + match[3]
    return (
        rec.get("subject") == setup.get("synthetic_subject")
        and rec.get("snapshot") == automation["environment"].get("snapshot")
        and rec.get("alias") == alias
        and declared in get
        and rec.get("identity") in get
        and re.fullmatch(
            r"/api/(?:v[0-9]+/)?(?:(?:users?|auth|account|profile)/)?(?:me|self|current)",
            rec.get("identity", ""),
        )
        and rec.get("status") == 200
        and rec.get("actor") == "member"
        and all(
            re.fullmatch("[0-9a-f]{64}", str(rec.get(k, "")))
            for k in ("subject", "snapshot", "before", "body")
        )
        and rec.get("before") == rec.get("after")
    )


def approved_samples(automation, path, alias):
    """Only replay a specific byte sequence on the same confirmed synthetic account."""
    actor = observed_actor(automation)
    if not actor:
        return []
    setup = automation["environment"]["onboarding"]
    samples = setup.get("read_samples", {}).get(path, {})
    if not isinstance(samples, dict):
        return []
    delivered = setup.get("requests", {}).get("POST " + path + " 200", 0)
    ok = {
        k
        for k, v in samples.items()
        if v == "success" and type(delivered) is int and delivered > 0
    }
    if verified_scope(automation, path, alias) and "POST " + path in setup.get(
        "blocked", {}
    ):
        ok.update(k for k, v in samples.items() if v == "deferred")
    # Collection listing might be deferred during sign-in. Require an
    # independently observed read by this actor on the exact declared GET.
    if (
        path.rsplit("/", 1)[-1].startswith("List")
        and ":" not in alias
        and "{" not in alias
    ):
        catalog = (automation.get("discovery") or {}).get("collections") or {}
        for record in catalog.get("probes", []):
            index = record.get("resource")
            if not (
                type(index) is int
                and 1 <= index <= len(catalog.get("candidates", []))
                and record.get("actor") == actor
                and record.get("status") == 200
                and record.get("observed_collection") is True
                and re.fullmatch(r"[a-f0-9]{64}", str(record.get("body", "")))
            ):
                continue
            target = catalog["candidates"][index - 1]
            if target.get("path") == alias and (
                (target.get("operation_notes") or {}).get("get")
                or (
                    automation.get("transport_contract") == 2
                    and target.get("read_text", {}).get("quote")
                    and {"method": "GET", "path": alias}
                    in [
                        {"method": e.get("method"), "path": e.get("path")}
                        for e in automation["discovery"].get("operations", [])
                    ]
                )
            ):
                ok.update(
                    k
                    for k, v in samples.items()
                    if v == "deferred" and "POST " + path in setup.get("blocked", {})
                )
    return sorted(k for k in ok if re.fullmatch(r"[0-9a-f]{64}", k))


# END OBSERVED TRANSPORT


def derive(root, automation):
    env = automation.get("environment") or {}
    if env.get("environment") != "isolated":
        return {}
    setup = (env.get("onboarding") or {}).get("requests") or {}
    witnessed = {
        k[5:-4]
        for k, v in setup.items()
        if k.startswith("POST /") and k.endswith(" 200") and type(v) is int and v > 0
    }
    if not witnessed and not observed_actor(automation):
        return {}
    approved = {}
    ambiguous = set()
    for file in sorted(root.rglob("*.proto")):
        try:
            if file.is_symlink() or not file.is_file() or file.resolve() != file:
                continue
            raw = file.read_bytes()
            rules = list(operations(raw.decode("utf-8"), bound=True))
        except (IndexError, ValueError, OSError, RuntimeError):
            continue
        for path, alias in rules:
            bound = approved_samples(automation, path, alias)
            if (path not in witnessed or ":" in alias) and not bound:
                continue
            if path in approved:
                ambiguous.add(path)
            approved[path] = dict(
                file=file.relative_to(root).as_posix(),
                sha256=hashlib.sha256(raw).hexdigest(),
                **(
                    {
                        "read": alias,
                        "samples": bound,
                        "actor": "member",
                        "transport": "batch_read"
                        if alias.endswith(":batchGet")
                        else "declared_get",
                        "empty": path in witnessed and ":" not in alias,
                    }
                    if bound
                    else {"get": alias}
                ),
            )
    return {path: item for path, item in approved.items() if path not in ambiguous}


# BEGIN TEMPORARY CONTEXT
def session_bootstrap(automation):
    """An observed empty handshake has its own permission, never a read or a test."""
    if observed_actor(automation) != "member":
        return None
    setup = automation["environment"]["onboarding"]
    proof = setup.get("session_start")
    if not isinstance(proof, dict) or set(proof) != {"path", "format"}:
        return None
    path = proof["path"]
    if not isinstance(path, str) or not re.fullmatch(
        r"/[a-zA-Z_]\w*(?:\.[a-zA-Z_]\w*)+/RefreshToken", path, re.ASCII
    ):
        return None
    count = setup.get("requests", {}).get("POST " + path + " 200", 0)
    if (
        type(count) is not int
        or count < 1
        or proof["format"] not in ("proto", "json")
        or setup.get("api_session") != "temporary"
        or setup.get("browser_binding")
        or not re.fullmatch(r"[0-9a-f]{64}", str(setup.get("synthetic_subject", "")))
    ):
        return None
    return dict(actor="member", path=path, format=proof["format"])


# END TEMPORARY CONTEXT


def handshake(req, origin):
    # Empty Connect request only. Never record or hash credentials.
    path = urlsplit(req.url).path
    if (
        req.method != "POST"
        or req.resource_type not in {"fetch", "xhr"}
        or req.url != origin + path
        or req.redirected_from is not None
        or not re.fullmatch(
            r"/[a-zA-Z_]\w*(?:\.[a-zA-Z_]\w*)+/RefreshToken", path, re.ASCII
        )
    ):
        return None
    h = req.headers
    if h.get("connect-protocol-version") != "1" or any(
        "override" in k or k in {"content-encoding", "x-method", "x-http-method"}
        for k in h
    ):
        return None
    body = req.post_data_buffer or b""
    pair = (h.get("content-type", "").lower().strip(), body)
    if pair == ("application/proto", b""):
        return dict(path=path, format="proto")
    if pair == ("application/json", b"{}"):
        return dict(path=path, format="json")
    return None


def denial(req, origin, permits, actor):
    """Closed categories only. Do not persist an attempted URI or request data."""
    if handshake(req, origin):
        return "session_start"
    form = fingerprint(req, origin)
    if not form:
        return "unapproved_operation"
    path, _, _ = form
    if path not in permits:
        return "missing_read_evidence"
    if permits[path].get("actor", actor) != actor:
        return "other_identity"
    return "different_input"


def fingerprint(req, origin):
    """Protocol and same-origin checks precede all content handling."""
    if (
        req.method != "POST"
        or req.resource_type not in ("fetch", "xhr")
        or req.redirected_from is not None
    ):
        return None
    path = urlsplit(req.url).path
    if (
        req.url != origin + path
        or not re.fullmatch(
            r"/[a-zA-Z_][A-Za-z_0-9.]*[.][A-Za-z_]\w*/(?:List|Get|BatchGet)[A-Z][A-Za-z0-9]*",
            path,
        )
        or _FORBIDDEN.search(path)
    ):
        return None
    headers = req.headers
    if (
        headers.get("connect-protocol-version") != "1"
        or any("override" in h for h in headers)
        or headers.get("content-encoding")
        or headers.get("x-http-method")
        or headers.get("x-method")
    ):
        return None
    media = headers.get("content-type", "").lower().strip()
    if media not in (
        "application/proto",
        "application/json",
        "application/json; charset=utf-8",
    ):
        return None
    body = req.post_data_buffer or b""
    return (
        path,
        transport_signature(media, body),
        (not body if media == "application/proto" else body == b"{}"),
    )


def remember(evidence, network, req, origin, verdict):
    if (
        network.get("phase") != "confirm"
        or network.get("member") is not True
        or "replay_registration" in network
    ):
        return
    try:
        sample = fingerprint(req, origin)
    except (AttributeError, TypeError, ValueError):
        return
    if not sample:
        return
    path, stamp, _ = sample
    bank = evidence.setdefault("read_samples", {}).setdefault(path, {})
    if bank.get(stamp) != "success":
        bank[stamp] = verdict


def permit(req, origin, rules, actor):
    sample = fingerprint(req, origin) if rules else None
    if not sample:
        return None
    path, stamp, empty = sample
    rule = rules.get(path)
    if not rule:
        return None
    if "samples" in rule and rule.get("actor") == actor and stamp in rule["samples"]:
        return dict(actor=actor, path=path, sample=stamp)
    if empty and ("get" in rule or rule.get("empty") is True):
        return dict(actor=actor, path=path)
    return None


def allowed(req, origin, rules, actor=None):
    return permit(req, origin, rules, actor) is not None


def public_permit(req, origin, rules, public):
    """Allow only the intersection of independently observed public and member reads."""
    if not public or "authorization" in req.headers:
        return None
    shape = fingerprint(req, origin)
    if not shape:
        return None
    path, stamp, _ = shape
    if stamp in rules.get(path, {}).get("samples", []) and stamp in public.get(
        path, []
    ):
        return dict(actor="anonymous", path=path, sample=stamp)
    return None


async def confirm_personal_reads(job, automation):
    """Issue only declared same-origin GETs under this temporary member's own path."""
    from ..verifyagent.projects import MANAGED_ORIGINS
    from ..verifyagent.response_json import response_json
    from ..verifyagent.schema import digest
    from . import visibility, followup
    import httpx

    if observed_actor(automation) != "member":
        return
    env = automation["environment"]
    setup = env["onboarding"]
    if (
        not setup.get("read_samples")
        or not session_bootstrap(automation)
        or job.sandbox.origin not in MANAGED_ORIGINS
        or job.target.namespace_header
        or job.sandbox.origin + "/" != job.target.base_url
        or env.get("snapshot") != job.project["source_sha256"]
    ):
        return
    inputs = {p for p, v in setup["read_samples"].items() if "deferred" in v.values()}
    if not inputs:
        return
    get = {
        x["path"]
        for x in automation["discovery"].get("operations", [])
        if x["method"] == "GET"
    }
    ids = sorted(
        p
        for p in get
        if re.fullmatch(
            r"/api/(?:v[0-9]+/)?(?:(?:users?|auth|account|profile)/)?(?:me|self|current)",
            p,
        )
    )
    if not ids:
        return
    root = job.scope.root.resolve()
    catalog = {}
    for file in root.rglob("*.proto"):
        try:
            if file.resolve() != file or not file.is_file():
                continue
            rules = list(operations(file.read_text(encoding="utf-8"), bound=True))
        except (OSError, RuntimeError, IndexError, ValueError):
            continue
        for path, alias in rules:
            if path in inputs:
                catalog[path] = None if path in catalog else alias

    async def read(endpoint):
        job.check_lease()
        visibility.writer_session(job, "member")
        headers = {"Cache-Control": "no-cache", "Accept": "application/json"}
        from ..verifyagent import sessions
        from ..verifyagent.security import TargetPolicy

        headers.update(sessions.scoped_api_auth(job.target, "member"))
        address = TargetPolicy(job.target).validate(endpoint)
        if address != job.sandbox.origin + endpoint:
            return None
        async with httpx.AsyncClient(
            trust_env=False,
            timeout=6,
            follow_redirects=False,
            cookies=sessions.cookies(job.target, "member"),
            headers=headers,
        ) as client:
            req = client.build_request("GET", address)
            if not ("cookie" in req.headers or "authorization" in req.headers):
                return None
            response = await client.send(req)
            if response.status_code == 200:
                return response_json(response.content)

    for path, alias in sorted(catalog.items()):
        match = personal_alias(alias) if alias else None
        if not match or not path.rsplit("/", 1)[-1].startswith("List"):
            continue
        if match[1] + match[2] + "/{" + match[2][:-1] + "}/" + match[3] not in get:
            continue
        for identity in ids:
            try:
                current = await read(identity)
                one = followup.principal(current)
                if not one:
                    continue
                # The current user's resource name provides the path. No ids from
                # generated plans, list responses or other identities are used.

                for key in ("user", "profile", "account"):
                    if isinstance(current.get(key), dict):
                        current = current[key]
                        break
                name = current.get("name")
                if not isinstance(name, str) or not re.fullmatch(
                    match[2] + r"/[a-zA-Z0-9_][a-zA-Z0-9_-]*", name
                ):
                    continue
                body = await read(match[1] + name + "/" + match[3])
                if not isinstance(body, (dict, list)):
                    continue
                last = followup.principal(await read(identity))
                if one != last:
                    continue
                rec = dict(
                    snapshot=env["snapshot"],
                    alias=alias,
                    actor="member",
                    status=200,
                    identity=identity,
                    before=one[1],
                    after=last[1],
                    body=digest(body),
                    subject=setup["synthetic_subject"],
                )
                automation.setdefault("personal_reads", {})[path] = rec
                break
            except (httpx.HTTPError, ValueError, TypeError, KeyError):
                continue
