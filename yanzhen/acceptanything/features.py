"""Import Cucumber features as authored behavior, with explicit provenance.

Never load step definitions. Scenario outlines provide grounded design material;
only a complete, unambiguous operation with a literal oracle earns direct credit.
"""

from __future__ import annotations
import re

from ..verifyagent.schema import digest
from .exploration import safe, path_ok

_PRIVATE = re.compile(
    r"(?i)\b(?:secrets?|passwords?|credentials?|tokens?|private[-_ ]?key|client_secret|api_key|authorization)\b|密码|密钥|口令|凭据"
)
_SKIP = re.compile(
    r"(?i)^@(?:wip|pending|ignore|manual|disabled|skip|quarantine|draft|fixme)\b"
)
_READ = re.compile(
    r"(?:(?:I\s+)?(?:send |request )?|我(?:请求|发起)\s*)GET\s+(/[\w./-]*)"
)
_STATUS = re.compile(
    r"(?i)(?:(?:the )?(?:response )?status(?: code)? (?:is|should be|must be)|(?:the )?response is|(?:应)?返回(?:状态码)?|响应状态码(?:应为|为))\s*(?:HTTP\s*)?([2-4]\d\d)[.。]?"
)
_PUBLIC = re.compile(
    r"(?i)(?:(?:I am |as )?(?:an? )?(?:anonymous (?:user|visitor)|guest|logged out|not signed in)|(?:我(?:是|以))?匿名(?:用户|访客))"
)


def explicit(steps):
    """A single safe anonymous read with one status; no silent dropping of other clauses."""
    if (
        len(steps) == 3
        and steps[0]["type"] == "Context"
        and _PUBLIC.fullmatch(steps[0]["text"])
    ):
        steps = steps[1:]
    if [s["type"] for s in steps] != ["Action", "Outcome"]:
        return
    action = _READ.fullmatch(steps[0]["text"])
    expect = _STATUS.fullmatch(steps[1]["text"])
    if not action or not expect:
        return
    path = action[1]
    if not path_ok(path) or "//" in path or ".." in path or _PRIVATE.search(path):
        return
    return dict(path=path, status=int(expect[1]))


def _line_indices(node, index):
    if isinstance(node, dict):
        if "location" in node and "id" in node:
            index[node["id"]] = node["location"]["line"]
        for value in node.values():
            _line_indices(value, index)
    elif isinstance(node, list):
        for value in node:
            _line_indices(value, index)


def register_features(scope):
    files = [p for p in scope.docs if p.lower().endswith(".feature") and safe(p)]
    if not files:
        return
    journal = scope.report["features"] = dict(version=1, documents=[], scenarios=[])
    try:
        from gherkin.parser import Parser
        from gherkin.pickles.compiler import Compiler
        from gherkin.errors import ParserError
    except ImportError:
        scope.report["limits"].append("缺少 Gherkin 解析器，场景只作阅读材料")
        journal["unavailable"] = True
        return
    for path in files:
        source = scope.docs[path]
        report = dict(path=path, version=digest(source), state="pending", total=0)
        journal["documents"].append(report)
        try:
            document = Parser().parse(source)
            document["uri"] = path
            pickles = Compiler().compile(document)
            index = {}
            _line_indices(document, index)
        except (
            ParserError,
            TypeError,
            ValueError,
            KeyError,
            IndexError,
            RecursionError,
            AttributeError,
        ) as e:
            report.update(state="invalid", error=type(e).__name__)
            scope.report["limits"].append(f"{path} 场景语法无法核对，保留其他来源")
            continue
        report.update(state="parsed", total=len(pickles))
        lines = source.splitlines()
        for sample in pickles:
            pos = sample["location"]["line"]
            record = dict(
                path=path,
                line=pos,
                sample=digest(
                    [path, pos, sample["name"], [s["text"] for s in sample["steps"]]]
                ),
            )
            journal["scenarios"].append(record)
            if any(_SKIP.match(t["name"]) for t in sample["tags"]):
                record["state"] = "inactive"
                continue
            steps = sample["steps"]
            if not steps or any(s.get("argument") for s in steps):
                record["state"] = "unbound_steps"
                continue
            origins = [index[i] for s in steps for i in s["astNodeIds"]]
            origin = index[sample["astNodeIds"][0]]
            first = min(origin, pos, *origins)
            end = max(origin, pos, *origins)
            expanded = len(sample["astNodeIds"]) != 1
            snippet = (
                "\n".join(lines[ix - 1] for ix in sorted({origin, pos, *origins}))
                if expanded
                else "\n".join(lines[first - 1 : end])
            )
            data = [
                dict(
                    type=s.get("type", "Unknown"),
                    text=s["text"],
                    line=index[s["astNodeIds"][0]],
                )
                for s in steps
            ]
            values = [sample["name"], snippet, *[s["text"] for s in steps]]
            if not all(safe(x) and not _PRIVATE.search(x) for x in values):
                record["state"] = "withheld"
                continue
            # An expanded example may be separated from its steps by unrelated
            # example rows. Keep only a reference to this one row and its steps.
            if expanded or first != origin or sample["tags"]:
                record.update(
                    state="context",
                    steps=data,
                    scenario_line=origin,
                    title=sample["name"],
                )
                continue
            match = explicit(data)
            if match and any(
                ix not in origins
                and lines[ix - 1].strip()
                and not lines[ix - 1].lstrip().startswith("#")
                for ix in range(origin + 1, end + 1)
            ):
                match = None
            entry = dict(
                id="feature-" + record["sample"][:20],
                path=path,
                line=first,
                text=snippet,
                version=digest(snippet),
                origin="feature",
                required=False,
                cases=[],
            )
            record.update(
                item=entry["id"],
                steps=data,
                scenario_line=origin,
                title=sample["name"],
                state="explicit" if match else "context",
            )
            if match:
                entry["read"] = match
            scope.report["obligations"].append(entry)
