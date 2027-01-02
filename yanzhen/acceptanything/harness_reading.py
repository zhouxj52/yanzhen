"""Build paginated evidence for local API design from authored documents only.

Lines are references, examples are usage hints and never authoritative outputs.
No claim is promoted to verified coverage here.  Each registered example keeps its
own disposition, including excerpts too large to send as one program.
"""

from __future__ import annotations

import ast
import json
import re
from collections import Counter, defaultdict, deque

from ..verifyagent.schema import digest
from ..verifyagent.security import Redactor
from . import harness_coverage as source
from . import harness_tools as tools

# A page is an inference context, not a work limit. Overflow opens a new page.
_PAGE = 15_000
_HEADING = re.compile(r"^\s{0,3}#{1,6}\s+\S")
_FENCE = re.compile(r"^\s*(`{3,}|~{3,})(.*)$")
_WORD = re.compile(r"[A-Za-z][A-Za-z0-9_]*")
_BEHAVIOR = re.compile(
    r"(?i)\b(?:returns?|yields?|reads?|saves?|writes?|loads?|creates?|replaces?|"
    r"removes?|updates?|inserts?|must|cannot|throws?|raises?|defaults?|rejects?|"
    r"when|if|otherwise|missing|empty|never|only|without|supports?|preserves?|"
    r"accepts?|adds?|allows?|prevents?|ensures?|keeps?|joins?|converts?|"
    r"checks?|parses?|merges?|uses?|sorts?|maps?|retrieves?|join(?:ing|ed)|builds?|register(?:s|ed|ing)?)\b|"
    r"返回|必须|不得|非空|不会|默认|读取|写入|创建|修改|更新|删除|插入|保留|"
    r"支持|拒绝|触发|抛出|包含|自动|如果|当.+时|否则|生成|检查|输出|转换|调用|创建|注册|构建|连接|合并"
)

_ACTION = re.compile(
    r"(?i)\b(?:returns?|yields?|rejects?|raises?|creates?|removes?|preserves?|writes?|"
    r"reads?|must|never|cannot|keeps?|appends?|ensures?|sets?|saves?|retrieves?|"
    r"updates?|sorts?|parses?|throws?|without|changes?|converts?)\b|"
    r"返回|必须|不得|非空|不会|读取|写入|生成|新增|保留|抛出|拒绝|删除|不变|保持"
)
_PUBLIC = re.compile(
    r"(?i)(?:^|/)(?:prd|specs?|requirements?|acceptance|contracts?|features?)(?:/|\.)"
)


def _size(text):
    # Chinese prose costs more tokens than ASCII code. Budget for source markers.
    return len(text) + 2 * (len(text) - len(text.encode("ascii", errors="ignore")))


def _safe(s):
    return bool(s.strip()) and "\x00" not in s and tools.clean(s) == s


def _body(body, redact):
    """Keep physical line numbers. Code fences cannot be cited as prose."""
    prose, headings, hints = {}, [], []
    fence = raw = None
    transcript = comment = False
    for i, line in enumerate(body.splitlines(), 1):
        if comment:
            comment = "-->" not in line
            continue
        if not fence and "<!--" in line:
            comment = "-->" not in line
            continue
        m = _FENCE.match(line)
        if fence:
            if m and m[1].startswith(fence) and not m[2].strip():
                fence = None
            elif raw and re.match(r"^\s*(?:>>>\s*)?(?:from|import)\s+", line):
                hints.append((i, line))
            continue
        if m:
            fence = m[1]
            raw = m[2].strip().lower() in (
                "",
                "py",
                "python",
                "python3",
                "pycon",
                "doctest",
            )
            continue
        if not line.strip():
            transcript = False
            continue
        if line.lstrip().startswith(">>> "):
            transcript = True
        if transcript or line.startswith(("    ", "\t", ".. code")):
            if re.match(r"^\s*(?:>>>\s*)?(?:from|import)\s+", line):
                hints.append((i, line))
            continue
        if (
            "\0" in line
            or tools.SECRET.search(line)
            or redact(line) != line
            or not any(ch.isalnum() for ch in line)
        ):
            continue
        if _HEADING.match(line):
            headings.append(i)
        if re.match(
            r"(?i)^\s*[*_]*\s*(?:example|returns?|parameters?|examples|示例|参数|返回值?|输出|样例|异常|结果|description|说明|exceptions?)\s*[:：*_ ]*$",
            line,
        ):
            continue
        prose[i] = line
    return prose, headings, hints


def _program(body, item, row, prior):
    code = item["code"]
    if not code.strip():
        return None
    if row.get("context"):
        if not prior:
            prior.extend(source.blocks(body))
        code, _ = source.restore(code, row["start"], prior)
    tree = ast.parse(code)
    if source.external(code) or not _safe(code):
        return None
    if source.missing(code) or any(
        isinstance(n, ast.Constant) and n.value is Ellipsis for n in ast.walk(tree)
    ):
        return None
    if not any(isinstance(n, ast.Call) for n in ast.walk(tree)):
        return None
    # Drop comments and example answers.  Do not move an RHS into an observation.
    if not any(isinstance(n, ast.Import | ast.ImportFrom) for n in tree.body):
        return None
    if any(isinstance(n, ast.Assert) for n in ast.walk(tree)):
        code = next((e[0] for e in source.projection(code) if e[2]), None)
        if not code or any(
            isinstance(n, ast.Assert) for n in ast.walk(ast.parse(code))
        ):
            return None
        return code
    return ast.unparse(tree)


def _keys(code):
    """Names bound by public imports and the calls consuming those bindings."""
    names = set()
    tree = ast.parse(code)
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            names.update(a.name for a in node.names if not a.name.startswith("_"))
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            names.add(node.func.attr)
    return names


def _rank(i, line, obligations):
    return (
        int(i in obligations),
        int(bool(_BEHAVIOR.search(line))),
        int(not _HEADING.match(line)),
    )


def _imports(lines, roots):
    for i, line in lines:
        if not _safe(line):
            continue
        stmt = line.strip().removeprefix(">>> ").strip()
        if not stmt.startswith(("from ", "import ")):
            continue
        try:
            nodes = ast.parse(stmt).body
        except (ValueError, SyntaxError, RecursionError):
            continue
        for n in nodes:
            if not isinstance(n, (ast.Import, ast.ImportFrom)) or getattr(
                n, "level", 0
            ):
                continue
            for a in n.names:
                mod = n.module if isinstance(n, ast.ImportFrom) else a.name
                if mod.split(".")[0] not in roots or any(
                    p.startswith("_") for p in mod.split(".")
                ):
                    continue
                if a.name.startswith("_") or a.name == "*":
                    continue
                yield (
                    i,
                    mod,
                    (
                        f"from {mod} import {a.name}"
                        if isinstance(n, ast.ImportFrom)
                        else f"import {mod}"
                    ),
                )


def _usage_hints(tree, roots, topic):
    """Extract actual straight-line calls, including code inside a demonstration wrapper.

    Every binding carries its source statements, so a callback, unknown input
    or control-flow dependency cannot silently turn into a different operation.
    These snippets are never executed by the reader or added to cited lines.
    """
    emitted = set()

    def walk(body, inherited, public):
        env = inherited.copy()
        public = public.copy()
        for row in body:
            if isinstance(row, (ast.Import, ast.ImportFrom)):
                for alias in row.names:
                    name = alias.asname or alias.name.split(".")[0]
                    env.pop(name, None)
                    public.discard(name)
                    mod = row.module if isinstance(row, ast.ImportFrom) else alias.name
                    if (
                        not mod
                        or getattr(row, "level", 0)
                        or mod.split(".")[0] not in roots
                        or alias.name == "*"
                        or any(
                            part.startswith("_")
                            for part in (mod + "." + alias.name).split(".")
                        )
                    ):
                        continue
                    if isinstance(row, ast.ImportFrom):
                        stmt = f"from {mod} import {alias.name}"
                    else:
                        stmt = f"import {mod}"
                    if source.group({"topic": mod}) == topic:
                        public.add(name)
                    env[name] = (
                        (
                            row.lineno,
                            row.col_offset,
                            stmt + (f" as {alias.asname}" if alias.asname else ""),
                        ),
                    )
                continue
            if isinstance(row, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                env.pop(row.name, None)
                public.discard(row.name)
                if not isinstance(row, ast.ClassDef) and not row.decorator_list:
                    # No body can borrow globals shadowed by its arguments/locals.
                    shadowed = {
                        x.arg for x in ast.walk(row.args) if isinstance(x, ast.arg)
                    }
                    shadowed.update(
                        x.id
                        for x in ast.walk(row)
                        if isinstance(x, ast.Name) and isinstance(x.ctx, ast.Store)
                    )
                    yield from walk(
                        row.body,
                        {k: v for k, v in env.items() if k not in shadowed},
                        public - shadowed,
                    )
                continue
            if (
                isinstance(row, ast.If)
                and ast.unparse(row.test) == "__name__ == '__main__'"
                and not row.orelse
            ):
                yield from walk(row.body, env, public)
                break
            if not isinstance(row, (ast.Expr, ast.Assign, ast.AnnAssign, ast.Return)):
                break
            value = row.value
            if value is None:
                break
            if (
                isinstance(row, ast.Expr)
                and isinstance(value, ast.Call)
                and isinstance(value.func, ast.Name)
                and value.func.id == "print"
                and len(value.args) == 1
                and not value.keywords
            ):
                value = value.args[0]
            names = list(
                dict.fromkeys(x.id for x in ast.walk(value) if isinstance(x, ast.Name))
            )
            targets = (
                row.targets
                if isinstance(row, ast.Assign)
                else [row.target]
                if isinstance(row, ast.AnnAssign)
                else []
            )
            if not all(isinstance(t, ast.Name) for t in targets):
                break
            if not all(k in env for k in names) or any(
                isinstance(
                    x,
                    (
                        ast.Lambda,
                        ast.NamedExpr,
                        ast.ListComp,
                        ast.SetComp,
                        ast.DictComp,
                        ast.GeneratorExp,
                        ast.Yield,
                        ast.YieldFrom,
                        ast.Compare,
                        ast.IfExp,
                    ),
                )
                or isinstance(x, ast.Attribute)
                and x.attr.startswith("_")
                or isinstance(x, ast.Constant)
                and x.value is Ellipsis
                for x in ast.walk(value)
            ):
                # A call that needs a custom object may also mutate its arguments.
                for k in names + [t.id for t in targets]:
                    env.pop(k, None)
                continue
            chain = set().union(*(env[k] for k in names))
            calls = isinstance(value, (ast.Call, ast.Await))
            # Number each statement to preserve intentional repetitions and the
            # original order when argument references occur in a different order.
            owner = value
            while isinstance(
                owner, (ast.Attribute, ast.Call, ast.Await, ast.Subscript)
            ):
                owner = owner.func if isinstance(owner, ast.Call) else owner.value
            local = isinstance(owner, ast.Name) and owner.id in public
            if calls and local and chain:
                rendered = "\n".join(
                    [*(s for _, _, s in sorted(chain)), ast.unparse(value)]
                )
                if (
                    rendered not in emitted
                    and _size(rendered) <= _PAGE // 8
                    and not source.external(rendered)
                    and _safe(rendered)
                    and not source.missing(rendered)
                ):
                    emitted.add(rendered)
                    yield rendered
            if targets or calls and names:
                expr = ast.unparse(value)
                stmt = " = ".join([*(t.id for t in targets), expr])
                stmt = (row.lineno, row.col_offset, stmt)
                for target in targets:
                    env[target.id] = (*chain, stmt)
                    (public.add if local else public.discard)(target.id)
                if calls:
                    for k in names:
                        if k not in {t.id for t in targets} and not all(
                            x.startswith(("import ", "from ")) for _, _, x in env[k]
                        ):
                            env[k] = (*chain, stmt)
            if isinstance(row, ast.Return):
                break

    yield from walk(tree.body, {}, set())


def _complement(packets, bank, roots):
    """Supply at most one related usage to a page that otherwise has imports only."""
    hints = defaultdict(list)
    todo = {}
    for i, p in enumerate(packets):
        codes = [s for d in p["documents"] for s in d["examples"]]
        if not any(
            isinstance(n, ast.Call) for code in codes for n in ast.walk(ast.parse(code))
        ):
            todo[i] = codes
    needed = {packets[i]["topic"] for i in todo}
    for topic, path, start, tree in bank:
        if topic not in needed:
            continue
        try:
            for code in _usage_hints(tree, roots, topic):
                refs = {
                    stmt
                    for _, mod, stmt in _imports(enumerate(code.splitlines()), roots)
                    if source.group({"topic": mod}) == topic
                }
                names = _keys(code)
                hints[topic].append(
                    (
                        path,
                        start,
                        code,
                        refs,
                        names,
                        names - _keys("\n".join(sorted(refs))),
                    )
                )
        except (ValueError, TypeError, SyntaxError, RecursionError, OverflowError):
            continue
    receipts = []
    used = set()
    for index, snippets in todo.items():
        page = packets[index]
        docs = page["documents"]
        paths = {d["path"] for d in docs}
        words = set(
            _WORD.findall(" ".join(t for d in docs for t in d["lines"].values()))
        )
        declarations = {
            stmt
            for code in snippets
            for _, _, stmt in _imports(enumerate(code.splitlines()), roots)
        }
        ranked = []
        for path, start, code, refs, names, methods in hints[page["topic"]]:
            if not refs & declarations:
                continue
            same = path in paths
            matches = names & words
            if not same and not matches:
                continue
            rank = (
                not bool(matches),
                not same,
                code in used,
                not bool(matches & methods),
                not bool(methods),
                -len(matches),
                _size(code),
            )
            ranked.append((rank, path, start, code))
        if not ranked:
            continue
        # Repeated import fragments under one document can share a declaration.
        # Keep the original public names and never move them to another document.
        compact = []
        for d in docs:
            modules = defaultdict(list)
            direct = []
            for code in d["examples"]:
                for n in ast.parse(code).body:
                    if isinstance(n, ast.ImportFrom):
                        modules[n.module].extend(ast.unparse(a) for a in n.names)
                    else:
                        direct.append(ast.unparse(n))
            lines = [
                *dict.fromkeys(direct),
                *(
                    f"from {m} import {', '.join(dict.fromkeys(names))}"
                    for m, names in modules.items()
                ),
            ]
            compact.append({**d, "examples": ["\n".join(lines)] if lines else []})
        for _, path, start, code in sorted(ranked):
            updated = [
                {**d, "examples": [code, *d["examples"]]} if d["path"] == path else d
                for d in compact
            ]
            if path not in paths:
                updated.append(
                    {"path": path, "lines": {}, "examples": [code], "obligations": []}
                )
            if _size_json({**page, "documents": updated}) > _PAGE:
                continue
            used.add(code)
            page["documents"] = updated
            receipts.append(
                {
                    "page": index,
                    "path": path,
                    "start": start,
                    "usage": digest(code),
                    "neighbor": path not in paths,
                }
            )
            break
    return receipts


def _signature(code):
    """Page repeated inputs together when their operation and contract match."""
    tree = ast.parse(code)
    for n in ast.walk(tree):
        if isinstance(n, ast.Constant) and type(n.value) in {str, float, int}:
            n.value = type(n.value).__name__
    return digest(ast.dump(tree))


def _fragments(parts, rows, bindings, notes):
    """Find the guidance for an example in its section and related declarations."""
    prose, heads, imports = parts
    if not prose:
        return
    sections = {}
    heads_set = set(heads)
    # In a reference manual the short paragraph immediately below an API
    # signature usually defines its behavior, even without a modal verb.
    definitions = set()
    cursor = 0
    current = 0
    for i in sorted(set(prose) | {x["start"] for x in rows} | {i for i, _ in imports}):
        while cursor < len(heads) and heads[cursor] <= i:
            current = heads[cursor]
            cursor += 1
        sections[i] = current
    by_heading = defaultdict(list)
    for i in prose:
        by_heading[sections[i]].append(i)
    names = defaultdict(set)
    for heading in heads:
        for word in _WORD.findall(prose.get(heading, "")):
            names[word].add(heading)
    for k, values in by_heading.items():
        if k and re.search(
            r"(?i)\b(?:function|method|class|func|async|api|property)\b|\w+\(",
            prose.get(k, ""),
        ):
            first_line = next(
                (
                    i
                    for i in values
                    if i != k and not prose[i].lstrip().startswith(("- ", "* ", "|"))
                ),
                None,
            )
            if first_line and len(prose[first_line].strip()) >= 6:
                definitions.add(first_line)
    for r in rows:
        key = sections[r["start"]]
        # A doc block can cover several public functions. Include matching sibling
        # sections such as the reader and the writer, even if only one has an example.
        anchors = {key}
        for word in r["names"]:
            anchors.update(names.get(word, ()))
        candidate = {i for anchor in anchors for i in by_heading[anchor]}
        linked = {
            i
            for i in bindings
            if i in prose and any(n in r["names"] for n in _WORD.findall(prose[i]))
        }
        candidate.update(linked)
        # Short guide paragraphs often give a reference to the preceding definition.
        if not any(
            i not in heads_set and _BEHAVIOR.search(prose[i]) for i in candidate
        ) and any(
            word in prose.get(key, "")
            for word in ("Example", "Usage", "示例", "样例", "用法")
        ):
            prev = [v for v in heads if v < key]
            if prev:
                candidate.update(by_heading[prev[-1]])
        useful = {
            i
            for i in candidate
            if i in bindings
            or i in definitions
            or (_BEHAVIOR.search(prose[i]) and i not in heads_set)
        }
        if not r["full"]:
            # A dependency appearing in a setup snippet is not a declared API.
            symbols = r["names"]
            related = {
                i for i in candidate if symbols.intersection(_WORD.findall(prose[i]))
            }
            useful = {
                i
                for i in useful
                if (_ACTION.search(prose[i]) or i in definitions)
                and (i in related or sections[i] in related)
            }
            if not useful:
                notes[r["index"]] = "undocumented_import"
                continue
            candidate = useful | related
        if not useful and r["full"]:
            useful = {
                i
                for i in candidate
                if i not in heads_set
                and len(prose[i].strip()) >= 8
                and any(w in r["names"] for w in _WORD.findall(prose[i]))
            }
        if not useful:
            notes[r["index"]] = "missing_behavior"
            continue
        # Keep nearby explanation, avoid large unrelated installation/parameter lists.
        neighbors = {
            j
            for i in useful
            for j in (i - 1, i + 1)
            if j in candidate and sections[j] == sections[i] and _size(prose[j]) < 130
        }
        candidate &= useful | anchors | neighbors
        # Never silently replace a documented import with a fake implementation.
        # When the example needs user-defined classes, let the agent construct a
        # standalone program from actual public imports and contract prose.
        if r.get("complex"):
            candidate &= useful | {key}

        chosen = set()
        cost = 0
        emitted = False
        order = sorted(
            candidate,
            key=lambda i: (
                *_rank(i, prose[i], bindings),
                i in anchors,
                -abs(i - r["start"]),
            ),
            reverse=True,
        )
        for i in order:
            weight = _size(prose[i]) + 12
            if weight > _PAGE // 2:
                continue
            if i not in useful and cost + weight > 1100:
                continue
            if cost + weight > _PAGE // 4 and chosen & useful:
                if i not in useful:
                    continue
                yield r, {n: prose[n] for n in sorted(chosen)}, len(chosen & useful)
                chosen.clear()
                cost = 0
                emitted = True
            cost += weight
            chosen.add(i)
        if chosen & useful:
            yield r, {i: prose[i] for i in sorted(chosen)}, len(chosen & useful)
        elif not emitted:
            notes[r["index"]] = "needs_context"


def _size_json(item):
    return _size(json.dumps(item, ensure_ascii=False))


def _doc(path, lines, examples, links):
    return {
        "path": path,
        "lines": {str(k): lines[k] for k in sorted(lines)},
        "examples": list(dict.fromkeys(examples)),
        "obligations": list(
            dict.fromkeys(v for k in sorted(lines) for v in links.get(k, ()))
        ),
    }


def _assemble(groups, focus, links, notes):
    packets = []

    for topic in sorted(groups, key=lambda t: (-max(v[0] for v in groups[t]), t)):
        page = None
        for _, path, lines, code, idx in sorted(
            groups[topic], key=lambda v: (-(v[0] // 100), v[1], min(v[2]), str(v[4]))
        ):
            additions = [(path, lines, [code])]
            if page is None or not _extend(page, additions, links):
                new = {"topic": topic, "focus": focus, "documents": []}
                if not _extend(new, additions, links):
                    notes[idx] = "needs_context"
                    continue
                packets.append(new)
                page = new
            notes[idx] = "queued"
    # Round-robin so a very large module never displaces smaller modules.
    work = defaultdict(deque)
    for page in packets:
        work[page["topic"]].append(page)
    out = []
    pending = deque(work.values())
    while pending:
        queue = pending.popleft()
        out.append(queue.popleft())
        if queue:
            pending.append(queue)
    return out


def _extend(page, additions, links):
    """Add evidence atomically. Keep all its usage hints on the same page."""
    docs = {d["path"]: d for d in page["documents"]}
    for path, lines, examples in additions:
        old = docs.get(path)
        previous = {int(k): v for k, v in old["lines"].items()} if old else {}
        hints = old["examples"] if old else []
        docs[path] = _doc(path, {**previous, **lines}, hints + examples, links[path])
    merged = {**page, "documents": list(docs.values())}
    if _size_json(merged) > _PAGE:
        return False
    page.update(merged)
    return True


def _attach(packets, extra, links, symbols):
    """Prefer the original document. Cross-file references need an unambiguous name.

    Never infer a relation from a previously attached reference. Full pages carry
    forward an original usage and its source paragraph to a fresh page.
    """
    seen = {v for p in packets for d in p["documents"] for v in d["obligations"]}
    candidates = defaultdict(list)
    by_path = defaultdict(set)
    for page in packets:
        for d in page["documents"]:
            by_path[d["path"]].add(page["topic"])
            for code in d["examples"]:
                candidates[page["topic"]].append(
                    (page, d, code, set(_WORD.findall(code)))
                )
    spill = {topic: examples[-1][0] for topic, examples in candidates.items()}
    for path, lines in extra.items():
        for n, text in lines.items():
            if seen.intersection(links[path][n]):
                continue
            words = set(_WORD.findall(text))
            topics = {
                t
                for t in candidates
                if "." in t
                and re.search(r"(?<![.\w])" + re.escape(t) + r"(?!\w)", text)
            }
            if not topics and (_PUBLIC.search(path) or path in by_path):
                topics = {
                    t
                    for word in words
                    for t in symbols.get(word, ())
                    if len(symbols[word]) == 1
                }
            if not topics:
                topics = by_path.get(path, ())
            if len(topics) != 1:
                continue
            topic = next(iter(topics))
            if path in by_path and topic not in by_path[path]:
                continue
            # Route to the closest original example. Do not choose a different
            # function just because it has space left on its page.
            keys = {w for w in words if topic in symbols.get(w, ())}
            eligible = []
            for page, d, code, used in candidates[topic]:
                if path in by_path and d["path"] != path:
                    continue
                overlap = len(keys & used)
                nearest = (
                    min(d["lines"], key=lambda i: abs(int(i) - n))
                    if d["path"] == path
                    else next(iter(d["lines"]))
                )
                distance = abs(int(nearest) - n) if d["path"] == path else 0
                eligible.append((-overlap, distance, nearest, page, d, code))
            if not eligible:
                continue
            _, _, nearest, page, doc, code = min(eligible, key=lambda v: v[:2])
            additions = [(path, {n: text}, [])]
            if not _extend(page, additions, links):
                additions.append(
                    (doc["path"], {int(nearest): doc["lines"][nearest]}, [code])
                )
                if topic not in spill or not _extend(spill[topic], additions, links):
                    new = {"topic": topic, "focus": page["focus"], "documents": []}
                    if not _extend(new, additions, links):
                        continue
                    spill[topic] = new
                    packets.append(new)
            seen.update(links[path][n])


def source_index(docs, inventory, examples, obligations, focus, *, local_roots=()):
    """Return work pages and auditable reading dispositions. Never execute a snippet."""
    roots = set(local_roots)
    by_path = defaultdict(list)
    notes = {}
    links = defaultdict(lambda: defaultdict(list))
    blocked = defaultdict(set)
    current = {}
    for o in obligations:
        if (
            o.get("path") in docs
            and o.get("line")
            and o.get("id")
            and o.get("origin") != "withheld"
        ):
            p, n = o["path"], o["line"]
            if p not in current:
                current[p] = docs[p].splitlines()
            if (
                type(n) is int
                and 1 <= n <= len(current[p])
                and ("text" not in o or o["text"] == current[p][n - 1])
            ):
                links[p][n].append(o["id"])
    for idx, r in enumerate(inventory):
        name = r["path"]
        if r.get("topic"):
            roots.add(r["topic"].split(".")[0])
        if name not in docs:
            notes[idx] = "missing_document"
        elif not r.get("topic") or r.get("reason") in (
            "external",
            "placeholder",
            "invalid",
        ):
            notes[idx] = r.get("reason", "no_local_import")
            if r.get("reason") == "external":
                end = r.get("end", r["start"])
                if idx < len(examples) and examples[idx].get("path") == name:
                    end = max(
                        end,
                        r["start"]
                        + len(examples[idx].get("code", "").splitlines())
                        - 1,
                    )
                blocked[name].update(range(r["start"], end + 1))
        else:
            by_path[name].append((idx, r))
    groups = defaultdict(list)
    seen = set()
    redact = Redactor()
    material = []
    bank = {}
    extra = {}
    symbols = defaultdict(set)
    for path, doc in sorted(docs.items()):
        if not _safe(path):
            for idx, _ in by_path[path]:
                notes[idx] = "withheld"
            continue
        if not by_path[path] and "import " not in doc and not links[path]:
            continue
        prior = []
        parts = _body(doc, redact)
        prose = parts[0]
        if links[path]:
            extra[path] = {n: prose[n] for n in links[path] if n in prose}
        ready = []
        used_imports = set()
        for idx, r in by_path[path]:
            if idx >= len(examples) or (path, r["start"]) != (
                examples[idx].get("path"),
                examples[idx].get("start"),
            ):
                notes[idx] = "missing_source"
                continue
            item = examples[idx]
            try:
                code = _program(doc, item, r, prior)
            except (
                ValueError,
                TypeError,
                SyntaxError,
                RecursionError,
                IndexError,
                OverflowError,
            ):
                code = None
            imports = (
                list(_imports(enumerate(code.splitlines()), roots)) if code else []
            )
            if not imports:
                notes[idx] = (
                    "unusable_example"
                    if r.get("cases")
                    else r.get("reason", "missing_source")
                )
                continue
            mod = source.group(r)
            used_imports.update(imports)
            tree = ast.parse(code)
            dependency = any(
                isinstance(x, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
                for x in tree.body
            )
            if dependency:
                display = "\n".join(dict.fromkeys(t for _, _, t in imports))
            ready.append(
                {
                    "index": idx,
                    "start": r["start"],
                    "topic": mod,
                    "code": display if dependency else code,
                    "names": _keys(code),
                    "full": True,
                    "complex": dependency,
                    "tree": tree,
                }
            )
        # Some package docs contain imports and a documented signature without a
        # runnable checkpoint. Keep this as a prompt for design, not as a test.
        if roots and ("import " in doc):
            _, _, hints = parts
            supplied = {t for _, _, t in used_imports}
            for i, module, code in _imports(hints, roots):
                if code not in supplied and i not in blocked[path]:
                    supplied.add(code)
                    ready.append(
                        {
                            "index": f"{path}:{i}:{code}",
                            "start": i,
                            "topic": ".".join(module.split(".")[:3]),
                            "code": code,
                            "names": _keys(code) or {module.rsplit(".", 1)[-1]},
                            "full": False,
                        }
                    )
        for r, lines, score in (
            _fragments(parts, ready, links[path], notes) if ready else ()
        ):
            material.append((path, r, lines, score))
            if r["full"]:
                bank[r["index"]] = (r["topic"], path, r["start"], r["tree"])
            for name in r["names"]:
                if "_" in name or any(ch.isupper() for ch in name):
                    symbols[name].add(r["topic"])
    # A repeated example is a usage alias, not a reason to lose distinct clauses.
    for path, r, lines, score in sorted(
        material, key=lambda x: (not x[1]["full"], -x[3], x[0], x[1]["start"])
    ):
        idx = r["index"]
        topic = r["topic"]
        code = r["code"]
        refs = set(links[path]) & lines.keys()
        key = (topic, _signature(code), tuple(lines.values()), path if refs else "")
        if key in seen:
            notes[idx] = "duplicate_material"
            continue
        seen.add(key)
        priority = (
            200 if r["full"] and not r.get("complex") else 100 if r["full"] else 0
        )
        groups[topic].append((priority + min(score, 99), path, lines, code, idx))
    packets = _assemble(groups, tools.clean(focus), links, notes)
    _attach(packets, extra, links, symbols)
    hints = _complement(packets, bank.values(), roots)
    from . import harness_requirements

    supplemental = harness_requirements.attach(
        packets, docs, obligations, sorted(roots)
    )
    ids = {v for p in packets for d in p["documents"] for v in d["obligations"]}
    report = {
        "documents": len(docs),
        "packets": len(packets),
        "inventory": len(inventory),
        "usage_hints": hints,
        "additional_bindings": supplemental,
        "status": dict(
            Counter(notes.get(i, "missing_behavior") for i in range(len(inventory)))
        ),
        "imports": sum(isinstance(k, str) and v == "queued" for k, v in notes.items()),
        "import_only": [
            i
            for i in sorted({r["index"] for _, r, _, _ in material if r.get("complex")})
            if notes.get(i) == "queued"
        ],
        "gaps": [
            {
                "index": i,
                "path": tools.clean(r["path"]),
                "line": r["start"],
                "reason": notes.get(i, "missing_behavior"),
            }
            for i, r in enumerate(inventory)
            if notes.get(i) != "queued"
        ],
        "unlinked": [
            o["id"] for o in obligations if o.get("id") and o["id"] not in ids
        ],
    }
    if not docs:
        report["reason"] = "missing_documents"
    elif not packets:
        report["reason"] = "no_grounded_public_examples"
    return packets, report


def packets(docs, inventory, examples, obligations, focus, **kwargs):
    return source_index(docs, inventory, examples, obligations, focus, **kwargs)[0]


def coverage(docs, inventory, examples, obligations, focus, **kwargs):
    return source_index(docs, inventory, examples, obligations, focus, **kwargs)[1]
