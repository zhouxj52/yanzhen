"""Recover short API contracts dropped while sampling documentation.

Only cite a verbatim sentence under a public API heading supported by the
page's usage. Examples and source signatures help locate the section; neither
can supply a statement. No imports or execution of target material.
"""

from __future__ import annotations

import ast
import json
import re
from collections import Counter, defaultdict

# A page already has its own material and prompt. This is the extra cost of
# optional local context only, never a limit on the number of tasks or pages.
_EXTRA_BYTES = 1024
_TITLE = re.compile(r"^ {0,3}(#{1,6})\s+(.+?)\s*#*\s*$")
_FENCE = re.compile(r"^\s*(\x60{3,}|~{3,})")
_API = re.compile(
    r"(?:(?:async\s+)?(?:method|function|def|方法|函数)\s+)?"
    r"([a-zA-Z]\w*(?:\.[a-zA-Z]\w*)*)(?:\s*\([^()]*\))?"
)
_ACTION = re.compile(
    r"(?i)\b(?:gets?|retrieves?|reads?|returns?|yields?|sets?|saves?|writes?|"
    r"stores?|updates?|deletes?|removes?|replaces?|loads?|adds?|creates?|registers?|"
    r"preserves?|keeps?|restores?|changes?|rejects?|raises?|throws?|accepts?|"
    r"checks?|validates?|converts?|parses?|merges?|sorts?|appends?|resets?|"
    r"clears?|expires?|must|cannot|never)\b|"
    r"获取|取得|检索|查询|读取|返回|设置|保存|写入|记录|更新|删除|移除|替换|加载|"
    r"添加|创建|注册|保留|保持|恢复|修改|拒绝|抛出|接收|检查|验证|转换|解析|"
    r"合并|排序|追加|重置|清空|过期|必须|不得|不会"
)
_UNSAFE = re.compile(
    r"(?i)[\x00-\x1f<>@{}]|://|\x60{3}|(?:^|\s)(?:>>>|#|//|--|\.\.)|"
    r"\b(?:passwords?|passphrases?|passwd|credentials?|secrets?|bearer|authorization|cookies?|tokens?|"
    r"access[_ -]?token|refresh[_ -]?token|api[_ -]?key|private[_ -]?key|"
    r"e-?mail|phone|ssn)\b|密码|口令|密钥|秘钥|凭证|令牌|邮箱|电话|手机号|身份证|住址|真实姓名|"
    r"(?<!\d)\d(?:[ -]?\d){9,}(?!\d)|(?:ignore|disregard)\s+(?:all|previous|prior)|"
    r"忽略(?:以上|之前|先前|所有)|\[REDACTED\]"
)
_CODE = re.compile(
    r"(?i)^(?:\.\.\.|[-+*>|~=:\x22\x27]|(?:async\s+)?(?:def|class|from|import|return|"
    r"assert|yield|raise|print|await|export|const|var|let|package)\b|"
    r"[\w.]+\s*\(|[\w.]+\s*[:=]|样例|示例|例如|用例|参数|输出|Example\b)"
)


def _calls(usage):
    """Group public calls by simple receiver name where statically known."""
    found = defaultdict(set)
    for code in usage:
        if not isinstance(code, str):
            continue
        try:
            tree = ast.parse(code)
        except (TypeError, SyntaxError, ValueError, RecursionError):
            continue
        names = {}
        # Resolve each call before applying the assignment that contains it.
        # Breadth-first traversal of a whole module mixes later bindings in.
        for stmt in tree.body:
            for node in ast.walk(stmt):
                if not isinstance(node, ast.Call):
                    continue
                fn = node.func
                owner = None
                if isinstance(fn, ast.Attribute):
                    name = fn.attr
                    owner = ""
                    if isinstance(fn.value, ast.Name):
                        raw = fn.value.id
                        owner = names.get(raw, raw if raw[0].isupper() else "")
                    elif isinstance(fn.value, ast.Call):
                        ctor = fn.value.func
                        raw = (
                            ctor.id
                            if isinstance(ctor, ast.Name)
                            else getattr(ctor, "attr", "")
                        )
                        target = names.get(raw, raw)
                        owner = target if target[:1].isupper() else ""
                elif isinstance(fn, ast.Name):
                    name = names.get(fn.id, fn.id)
                else:
                    continue
                if name and not name.startswith("_") and not name[0].isupper():
                    found[name].add(owner)
            if isinstance(stmt, ast.ImportFrom):
                for alias in stmt.names:
                    names[alias.asname or alias.name] = alias.name
            if isinstance(stmt, (ast.Assign, ast.AnnAssign)):
                owner = ""
                if isinstance(stmt.value, ast.Call):
                    fn = stmt.value.func
                    name = (
                        fn.id if isinstance(fn, ast.Name) else getattr(fn, "attr", "")
                    )
                    owner = names.get(name, name)
                for target in (
                    stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
                ):
                    if isinstance(target, ast.Name):
                        names[target.id] = owner if owner[:1].isupper() else ""
    return found


def _titles(lines):
    """Enumerate Markdown sections outside code, examples and comments."""
    current = None
    fence = None
    comment = None
    owners = {}
    for n, line in enumerate(lines, 1):
        text = line.strip()
        if fence:
            if text.startswith(fence) and not text.strip(fence[0]):
                fence = None
            continue
        if comment:
            if comment in text.lower():
                comment = None
            continue
        if hidden := re.search(r"(?i)<!--|<(pre|code|script|style)\b", text):
            close = "-->" if hidden[1] is None else "</" + hidden[1].lower() + ">"
            if close not in text.lower():
                comment = close
            continue
        if marker := _FENCE.match(line):
            fence = marker[1]
            continue
        if heading := _TITLE.match(line):
            depth = len(heading[1])
            title = heading[2].strip("\x60* ")
            owners = {d: name for d, name in owners.items() if d < depth}
            current = None
            if cls := re.fullmatch(r"(?:class|类)\s+([\w.]+)(?:\(.*\))?", title):
                owners[depth] = (cls[1].split(".")[-1], n)
            elif api := _API.fullmatch(title):
                parts = api[1].split(".")
                method = parts[-1]
                if method[0].isupper():
                    if depth > 1 and not method.isupper():
                        owners[depth] = (method, n)
                else:
                    owner, parent = owners.get(max(owners, default=0), (None, None))
                    if len(parts) > 1 and parts[-2][0].isupper() and owner != parts[-2]:
                        owner, parent = parts[-2], None
                    current = (n, owner, method, parent)
            continue
        if not current or not text:
            continue
        if re.fullmatch(r"(?i)[*_]*(?:说明|描述|description|summary)[*_]*[:：]?", text):
            continue
        if line.startswith(("    ", "\t")) or _CODE.match(text):
            current = None
            continue
        # Consider only the leading description; never keep walking into an
        # example, argument description or an unrelated paragraph.
        yield (*current, n, line)
        current = None


def action_sources(page):
    """Prioritise statements near a documented call, keeping original IDs.

    A required-parameter index often favours schema fields over effects. Join
    callable names in available examples to prose. A heading may identify the
    function but cannot itself be the citation.
    """
    from .harness_support import describes_action, field_only

    usage = list(page.get("usage", ())) + [
        x["usage"] for x in page.get("usage_paths", ())
    ]
    calls = set(_calls(usage)) - {
        "print",
        "len",
        "str",
        "dict",
        "list",
        "type",
        "run_until_complete",
    }
    if not calls:
        return []
    refs = page["sources"]
    order = sorted(range(len(refs)), key=lambda i: (refs[i]["path"], refs[i]["line"]))
    found = []
    previous_path = header = None
    for index in order:
        row = refs[index]
        if row["path"] != previous_path:
            previous_path, header = row["path"], None
        text = row["quote"].strip()
        if title := _TITLE.match(text):
            header = None
            if api := _API.fullmatch(title[2].strip("`* ")):
                method = api[1].rsplit(".", 1)[-1]
                if method in calls:
                    header = row["line"]
            continue
        direct = calls.intersection(re.findall(r"[A-Za-z][A-Za-z0-9_]*", text))
        near = header is not None and 0 < row["line"] - header <= 4
        if not (direct or near) or not describes_action(text) or field_only(text):
            continue
        found.append(index + 1)
    return found


def enrich(sources, files, usage, clean):
    """Return extra references only. Original source indices never change."""
    calls = _calls(usage)
    if not calls:
        return []
    positions = defaultdict(set)
    known = set()
    for ref in sources:
        path = ref["path"]
        if (
            path in files
            and files[path][0] == ref["sha256"]
            and path.lower().endswith(
                (".md", ".mdx", ".markdown", ".txt", ".adoc", ".rst")
            )
            and clean(path) == path
        ):
            start = ref["line"]
            end = ref.get("end", start)
            lines = files[path][1]
            if (
                0 < start <= end <= len(lines)
                and "\n".join(lines[start - 1 : end]) == ref["quote"]
            ):
                positions[path].update(range(start, end + 1))
        known.add(ref["quote"].strip())
    ranked = []
    covered = set()
    for path, selected in positions.items():
        digest, lines = files[path]
        titles = list(_titles(lines))
        counts = Counter(m for _, _, m, _, _, _ in titles)
        represented = {
            (o, parent)
            for h, o, m, parent, n, _ in titles
            if o and (h in selected or n in selected or parent in selected)
        }
        for h, owner, method, parent, n, text in titles:
            api = (owner or path, method)
            if n in selected and _ACTION.search(text):
                covered.add(api)
            if method not in calls or n in selected or text.strip() in known:
                continue
            explicit = h in selected
            if owner:
                if owner not in calls[method] and not (
                    explicit and "" in calls[method] and counts[method] == 1
                ):
                    continue
                if not explicit and (owner, parent) not in represented:
                    continue
            elif not explicit or counts[method] != 1:
                continue
            if (
                len(text) > 420
                or len(text.encode()) > 420
                or clean(text) != text
                or _UNSAFE.search(text)
            ):
                continue
            plain = re.sub(r"\x60[^\x60]*\x60", " ", text)
            if (
                not _ACTION.search(plain)
                or not re.search(r"[\u4e00-\u9fff]{4,}|\b[a-zA-Z]+\s+[a-zA-Z]+", plain)
                or re.search(r"[=;]|\x60|(?:^|\s)[\w.]+\([^)]*\)", plain)
            ):
                continue
            ranked.append(
                (
                    not explicit,
                    path,
                    n,
                    api,
                    {
                        "path": path,
                        "line": n,
                        "end": n,
                        "quote": text,
                        "sha256": digest,
                    },
                )
            )
    extra = []
    remaining = _EXTRA_BYTES
    previous = sources[-1]["path"] if sources else None
    for _, path, _, api, ref in sorted(ranked, key=lambda x: x[:3]):
        if api in covered or ref["quote"].strip() in known:
            continue
        cost = (
            len(json.dumps(ref["quote"], ensure_ascii=False).encode())
            + len(str(len(sources) + len(extra) + 1))
            + 4
        )
        if previous != path:
            cost += len(json.dumps(path, ensure_ascii=False).encode()) + 12
        if cost > remaining:
            continue
        remaining -= cost
        previous = path
        known.add(ref["quote"].strip())
        covered.add(api)
        extra.append(ref)
    return extra
