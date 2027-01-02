"""Retrieve original SDK usage only. No source, claim or expected answer is added.

Only the caller's current packet supplies admissible references. Candidate programs
are analysed statically, never imported or executed, and are returned verbatim.
"""

from __future__ import annotations

import ast
import json
import re
from collections import defaultdict
from typing import NamedTuple

from . import harness_coverage as coverage
from . import harness_tools as tools
from .harness_witness import _HELPERS

USAGE_ONLY = (
    "补充示例只用于学习公开接口的调用方法，验收标准与来源编号仍以当前材料包为准。"
)
_WINDOW = 2800
_WORD = re.compile(r"[A-Za-z][A-Za-z0-9_]*")
_INPUTS = {
    "print",
    "len",
    "str",
    "bytes",
    "int",
    "float",
    "dict",
    "bool",
    "list",
    "tuple",
    "set",
    "range",
    "sorted",
    "frozenset",
    "bytearray",
}
_UNSAFE_NODES = (
    ast.Lambda,
    ast.NamedExpr,
    ast.ListComp,
    ast.SetComp,
    ast.DictComp,
    ast.GeneratorExp,
    ast.IfExp,
    ast.Compare,
    ast.Yield,
    ast.YieldFrom,
)


def _cost(value):
    text = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    return len(text) + 2 * (len(text) - len(text.encode("ascii", "ignore")))


class _Usage(NamedTuple):
    imports: frozenset[str]
    active: frozenset[str]
    calls: tuple[str, ...]
    shape: tuple
    prints: bool


def _path(node, env):
    if isinstance(node, ast.Name):
        return env.get(node.id, "")
    if isinstance(node, ast.Attribute):
        parent = _path(node.value, env)
        if parent:
            return parent + "." + node.attr
    if isinstance(node, ast.Call):
        return _path(node.func, env)
    if isinstance(node, (ast.Subscript, ast.Await)):
        return _path(node.value, env)
    return ""


def _profile(code, roots):
    """Track actual call receivers through assignments. Unused imports do not count."""
    if (
        not isinstance(code, str)
        or not code.strip()
        or coverage.external(code)
        or tools.clean(code) != code
    ):
        return None
    try:
        tree = ast.parse(code)
        compile(
            tree,
            "<usage>",
            "exec",
            flags=ast.PyCF_ALLOW_TOP_LEVEL_AWAIT,
            dont_inherit=True,
        )
        env = {}
        imports = set()
        modules = set()
        calls = []
        shape = []
        prints = False
        for node in tree.body:
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                if getattr(node, "level", 0):
                    return None
                for alias in node.names:
                    prefix = (
                        (node.module + ".") if isinstance(node, ast.ImportFrom) else ""
                    )
                    path = prefix + alias.name
                    top = path.split(".")[0]
                    if top not in roots | _HELPERS or any(
                        x == "*" or x.startswith("_") for x in path.split(".")
                    ):
                        return None
                    if top in roots:
                        if prefix:
                            imports.add(path)
                        else:
                            modules.add(path)
                    env[alias.asname or alias.name.split(".")[0]] = (
                        path if alias.asname or prefix else top
                    )
                continue
            if (
                not isinstance(node, (ast.Expr, ast.Assign, ast.AnnAssign))
                or not node.value
                or isinstance(node, ast.Expr)
                and isinstance(node.value, ast.Constant)
            ):
                return None
            awaited = {
                a.value for a in ast.walk(node.value) if isinstance(a, ast.Await)
            }
            for part in ast.walk(node.value):
                if (
                    isinstance(part, _UNSAFE_NODES)
                    or isinstance(part, ast.Constant)
                    and part.value is Ellipsis
                ):
                    return None
                if isinstance(part, ast.Attribute) and part.attr.startswith("_"):
                    return None
                if (
                    isinstance(part, ast.Name)
                    and part.id not in env
                    and part.id not in _INPUTS
                ):
                    return None
                if not isinstance(part, ast.Call):
                    continue
                name = _path(part.func, env)
                if not name:
                    if (
                        not isinstance(part.func, ast.Name)
                        or part.func.id not in _INPUTS
                    ):
                        return None
                    prints |= part.func.id == "print"
                    continue
                if name.split(".")[0] in roots:
                    calls.append(name)
                    shape.append(
                        (
                            name,
                            part in awaited,
                            len(part.args),
                            tuple(sorted(k.arg or "**" for k in part.keywords)),
                        )
                    )
            targets = (
                node.targets
                if isinstance(node, ast.Assign)
                else [node.target]
                if isinstance(node, ast.AnnAssign)
                else []
            )
            origin = _path(node.value, env)
            for target in targets:
                if not isinstance(target, ast.Name):
                    return None
                env[target.id] = origin
        # "import app" cannot make every operation in the package relevant.
        # Canonicalize "app.Store(...)" and "from app import Store".
        for call in calls:
            parent = max(
                (m for m in modules if call.startswith(m + ".")), key=len, default=None
            )
            if parent:
                imports.add(parent + "." + call[len(parent) + 1 :].split(".")[0])
        active = frozenset(
            i for i in imports if any(c == i or c.startswith(i + ".") for c in calls)
        )
        return _Usage(frozenset(imports), active, tuple(calls), tuple(shape), prints)
    except (SyntaxError, ValueError, TypeError, RecursionError, OverflowError):
        return None


def _terms(text):
    words = {w.lower() for w in _WORD.findall(text)}
    # Natural-language requests can name a phase rather than a method. These
    # are only ranking preferences, never a substitute for an API relationship.
    for intent, terms in (
        ("准备|初始化|创建|启动|构造|实例化", "create init start setup new open build"),
        (
            "更新|写入|添加|保留|配置|保存",
            "update write set put add configure register save",
        ),
        (
            "读取|查询|获取|提取|读回|返回",
            "read get load list find retrieve fetch result",
        ),
        ("删除|清空|移除|清除", "delete clear remove reset"),
        ("读写", "read write get set"),
        ("执行|运行", "run invoke execute"),
        ("流式|流输出", "stream"),
        ("连接|绑定|组合", "connect connection bind"),
        ("分支|路由", "branch route"),
        ("会话", "session"),
        ("状态|上下文", "state context"),
    ):
        if re.search(intent, text):
            words.update(terms.split())
    return words


def supplement(page, pages, request, seen) -> list[dict]:
    """Return a new window of verbatim usage, deduplicating via the caller's set.

    Only explicit imports or unambiguous public names in this packet establish
    relevance. A free-text request may change ordering but cannot add new APIs.
    """
    roots = set(page.get("packages", ()))
    if not roots:
        return []
    topic = page.get("topic", "")
    current = set(page.get("usage", ()))
    signatures = page.get("signatures", "")
    documentation = "\n".join(
        s["quote"]
        for s in page.get("sources", [])
        if isinstance(s, dict) and isinstance(s.get("quote"), str)
    )
    words = set(_WORD.findall(documentation))
    request = request if isinstance(request, str) else ""
    query = _terms(request)
    # A rejected keyword is more specific than the rest of a failed program.
    mismatches = set(
        re.findall(r"""unexpected keyword argument ['"]([a-zA-Z_]\w*)['"]""", request)
    )
    explicit = {w.lower() for w in _WORD.findall(request)}
    documented = _terms(documentation)
    destructive = {"delete", "clear", "remove", "reset", "purge", "destroy", "drop"}
    profiles = {}

    def profile(code):
        if code not in profiles:
            profiles[code] = _profile(code, roots)
        return profiles[code]

    known = set()
    for snippet in (
        *current,
        *(s for s in signatures.splitlines() if s.startswith(("from ", "import "))),
    ):
        if p := profile(snippet):
            known.update(p.imports)
    existing = {p.shape for code in current | seen if (p := profile(code)) and p.calls}
    qualified = defaultdict(set)
    for match in re.finditer(
        r"(?<![a-zA-Z0-9_.])(?:[a-zA-Z][a-zA-Z0-9_]*\.)+[a-zA-Z][a-zA-Z0-9_]*",
        documentation,
    ):
        parts = match[0].split(".")
        if parts[0] in roots:
            for i in range(1, len(parts)):
                qualified[parts[i]].add(".".join(parts[: i + 1]))
    by_symbol = defaultdict(set)
    candidates = []
    for sibling in pages:
        if not sibling.get("id") or sibling["id"] == page.get("id"):
            continue
        for code in sibling.get("usage", ()):
            item = {"packet": sibling["id"], "topic": sibling["topic"], "usage": code}
            size = _cost(item) + 2
            if size > _WINDOW:
                continue
            p = profile(code)
            if not p or not p.active:
                continue
            for path in p.active:
                by_symbol[path.rsplit(".", 1)[-1]].add(path)
            if code in current or code in seen or p.shape in existing:
                continue
            candidates.append((item, p, size, p.active))
    ranked = []
    for item, p, size, active in candidates:
        same = topic == item["topic"]
        direct = active & known
        mentioned = set()
        for name in active:
            symbol = name.rsplit(".", 1)[-1]
            if symbol not in words or name in direct:
                continue
            unique = len(by_symbol[symbol]) == 1 and not any(
                k.endswith("." + symbol) for k in known
            )
            if name in qualified[symbol] or (
                not qualified[symbol]
                and unique
                and (same or "_" in symbol or any(c.isupper() for c in symbol[1:]))
            ):
                mentioned.add(name)
        related = direct | mentioned
        if not related:
            continue
        involved = {
            c for c in p.calls if any(c == r or c.startswith(r + ".") for r in related)
        }
        actions = {c.rsplit(".", 1)[-1] for c in involved}
        action_words = {
            part for a in actions for part in (a.lower(), *a.lower().split("_"))
        }
        if (action_words & destructive) - (query | documented):
            continue
        touches = len(query & action_words)
        depth = sum(any(c.startswith(r + ".") for r in related) for c in involved)
        noise = len(set(p.calls) - involved)
        # A large example merely instantiating the named class on the way to
        # exercising several unrelated APIs offers little guidance.
        if noise > len(involved) and not depth:
            continue
        kwargs = {
            key for name, _, _, keys in p.shape if name in involved for key in keys
        }
        matches_keyword = bool(mismatches & kwargs)
        rank = (
            not (matches_keyword if mismatches else bool(touches)),
            not bool(touches),
            -len(explicit & action_words),
            -touches,
            not same,
            not bool(direct),
            not bool(depth),
            noise,
            p.prints,
            -len(actions & words),
            -len(involved),
            size,
        )
        ranked.append((rank, item, p, size, actions))
    out = []
    used = set()
    remaining = _WINDOW
    exact = False
    for rank, item, p, size, actions in sorted(ranked, key=lambda row: row[0]):
        # If there are exact hits, keep this window focused. A subsequent
        # search can advance to the remaining usages without losing any hit.
        if out and rank[0] and exact:
            break
        if size > remaining or p.shape in existing or actions <= used:
            continue
        exact = not rank[0]
        seen.add(item["usage"])
        existing.add(p.shape)
        used.update(actions)
        out.append(item)
        remaining -= size
    return out


def public_routes(page, pages, query, seen, *, window=2600):
    """Search existing public call shapes in sibling modules, without importing source.

    Show another window on each explicit search. An entry can teach the model how
    to invoke a project, but is not a numbered source and cannot justify a check.
    """
    roots = {p.partition(".")[0] for p in page.get("packages", ())}
    if not roots:
        return []
    term = re.compile(r"[A-Z]+(?=[A-Z][a-z]|$)|[A-Z]?[a-z]+|[0-9]+")
    def tokens(text):
        return {w.lower() for w in term.findall(text) if len(w)>2}
    wanted = tokens(query) - roots - {"from","module","public","import","self","the","async","await","and","for","that","with","can","will","this","are","was","when","not","only","should","into","then","result","use"}
    if not wanted:
        return []
    local = {*page.get("public_entries", ()), *page.get("signatures", "").splitlines()}
    ranked = {}
    searched = set()
    for sibling in pages:
        topic = sibling.get("topic", "")
        if topic.partition(".")[0] not in roots or sibling["id"] == page["id"]:
            continue
        material = (topic, sibling.get("signatures",""),tuple(sibling.get("public_entries",())))
        if material in searched:
            continue
        searched.add(material)
        choices = [*material[1].splitlines(), *material[2]]
        imports = {line.split()[-1]:line for line in choices if
                   re.fullmatch(r"from [a-zA-Z][\w.]* import [a-zA-Z]\w*", line)
                   and line.split()[1].partition(".")[0] in roots}
        for line in choices:
            if not line or line in local or line in seen or line.startswith(("from ","import ")):
                continue
            name = line.partition("(")[0].split()[-1]
            args = line.partition("(")[-1]
            hits = tokens(name) & wanted
            params = tokens(args) & wanted
            if not hits and len(params)<2:
                continue
            score = (len(hits),len(params),sum(map(len,hits)),len(wanted & tokens(topic)))
            if line not in ranked or ranked[line][0] < score:
                ranked[line]=(score,sibling["id"],imports.get(name.partition(".")[0]))
    used = set()
    size = 0
    rows=[]
    for entry,(score,origin,header) in sorted(ranked.items(),key=lambda x:x[1][0],reverse=True):
        lines=[header,entry] if header and header not in used else [entry]
        length=sum(map(len,lines))
        if size and size+length>window:
            continue
        used.update(lines)
        seen.add(entry)
        rows.append(dict(packet=origin,entries=lines))
        size+=length
    return rows
