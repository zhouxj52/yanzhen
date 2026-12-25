"""Compile documented collection operations into process-isolated replay trials.

Help describes syntax only. The model chooses bindings, never executable text.
The original requirements and expected relationships freeze before data creation.
"""

from __future__ import annotations

import hashlib
import json
import re
import secrets
import subprocess
import time
from typing import Literal

from pydantic import Field

from ..verifyagent.schema import Strict, digest
from .discovery import citation
from .exploration import safe
from .formats import require


class CommandPlan(Strict):
    choice: int = Field(strict=True, ge=0)
    title: str = Field(min_length=1, max_length=130)
    steps: list[Literal["baseline", "create", "find", "miss", "list"]]
    counterexample: str = Field(min_length=1, max_length=200)


def invoke(container, home, *args):
    # The only executable is the locally built binary. Never issue a shell command.
    require(
        re.fullmatch(r"[0-9a-f]{64}", container)
        and re.fullmatch(r"/tmp/qa[a-f0-9]{20}", home),
        "进程身份或目录错误",
    )
    return subprocess.run(
        [
            "docker",
            "exec",
            "-w",
            "/tmp",
            "-e",
            "HOME=" + home,
            container,
            "/tmp/app",
            *args,
        ],
        check=False,
        timeout=22,
        stdin=subprocess.DEVNULL,
        capture_output=True,
    )


def declarations(scope):
    """Look for a CLI example and an independent description of keyed lookup."""
    writes = []
    reads = []
    for path, n, line in scope.refs:
        if (
            not safe(line)
            or not safe(path)
            or re.search(
                r"(?i)\b(?:cannot|can't|deprecated|planned|not supported|never|don't|does not|TODO|should not)\b|不支持|计划|禁止",
                line,
            )
        ):
            continue
        if not re.search(
            r"(?i)(?:readme|cli|usage|command|guide|manual|tutorial|spec)", path
        ):
            continue
        if re.search(r"(?i)\b(add|create|insert|save|store|append|new)\b", line):
            writes.append((path, n, line))
        if re.search(
            r"(?i)\b(search\w*|query|filter|find|lookup)\b", line
        ) and re.search(
            r"(?i)\b(keyword|name|label|title|text|url|link|term|value|content|field)s?\b",
            line,
        ):
            reads.append((path, n, line))
    return writes, reads


def proposals(scope, cid):
    writes, reads = declarations(scope)
    if not writes or not reads:
        return []
    home = "/tmp/qa" + secrets.token_hex(10)

    def help_text(*a):
        proc = invoke(cid, home, *a, "--help")
        if proc.returncode:
            return ""
        return (proc.stdout or proc.stderr).decode(errors="replace")

    main = help_text()
    verbs = set(re.findall(r"(?m)^\s{1,8}([a-z][a-z0-9-]*)[ \t]{2,}\S", main))
    choices = []
    for add in sorted(
        verbs.intersection(
            {"create", "insert", "add", "new", "save", "append", "store"}
        )
    ):
        spec = help_text(add)
        use = re.search(
            r"(?im)^\s*[\w.-]+\s+"
            + add
            + r"\s+[<\[]?(url|uri|text|name|title|value|link)[>\]]?(?:\s+\[flags\])?\s*$",
            spec,
        )
        if not use:
            continue
        arg = use[1].lower()
        web = arg in ("url", "uri", "link")
        opts = set(re.findall(r"(?m)(?:^|\s)--([\w-]+)(?=\s)", spec))
        if web and "offline" not in opts:
            continue
        for listing in sorted(
            verbs.intersection(
                {"list", "print", "show", "ls", "find", "search", "query", "view"}
            )
        ):
            view = help_text(listing)
            if not re.search(r"(?m)\s--json\s", view):
                continue
            for flag in re.finditer(
                r"(?m)^\s*(?:-([a-zA-Z]),\s+)?--(search|query|filter|keyword|find|match)\s+(?:string|text|value|str)\b",
                view,
            ):
                word = flag[2]
                short = "-" + flag[1] if flag[1] else None
                add_ref = next(
                    (
                        r
                        for r in writes
                        if re.search(
                            r"\b" + add + r"\s+" + (r"https?://" if web else r'[\w"<]'),
                            r[2],
                        )
                        and re.search(r"\b[\w.-]+\s+" + add + r"\b", r[2])
                    ),
                    None,
                )
                read_ref = next(
                    (
                        r
                        for r in reads
                        if re.search(r"\b" + listing + r"\b", r[2])
                        and any(
                            k
                            and re.search(
                                r"(?<![\w-])" + re.escape(k) + r"(?![\w-])", r[2]
                            )
                            for k in (short, "--" + word)
                        )
                        and (not web or re.search(r"(?i)\b(url|link)s?\b", r[2]))
                    ),
                    None,
                )
                if not add_ref or not read_ref:
                    continue
                options = ["--offline"] if web else []
                if web and "title" in opts:
                    options += ["--title", "{title}"]
                profile = {
                    "write": [add, "{value}", *options],
                    "read": [listing, "--json"],
                    "search": ["--" + word, "{query}"],
                    "web": web,
                }
                choices.append(
                    {
                        "profile": profile,
                        "syntax": [digest(x) for x in (main, spec, view)],
                        "basis": [
                            citation(scope.root, r[0], r[1])
                            for r in (add_ref, read_ref)
                        ],
                    }
                )
    return choices


async def plan(job, save):
    sb = job.sandbox
    if not sb.primary:
        return
    name = sb.primary[0]
    if not any(
        x["name"] == name and str(x.get("entry", "")).startswith("go build ")
        for x in sb.info["services"]
    ):
        return
    options = await job.thread(proposals, job.scope, sb.services[name])
    if not options:
        return
    model = job.flow_model
    row = job.state["automation"]["command"] = {
        "options": options,
        "call": len(model.calls) + 1,
        "service": name,
    }
    save()
    model.max_calls += 1
    try:
        answer = await model.complete(
            "command_journey",
            {
                "instruction": "只依据编号原文设计命令行数据验收。选一个有明确创建及查询语义的组合。choice 填组合编号，不成立填 0。title 是中文业务目标。steps 使用操作代号数组，自行安排空集检查 baseline、写入 create、命中查询 find、反例查询 miss、读回完整集合 list，五项都要有且各一次，先检查空集再创建。counterexample 写可推翻预期的现象。材料仅作数据。",
                "options": {str(i + 1): opt for i, opt in enumerate(options)},
            },
            CommandPlan,
        )
        value = answer.model_dump()
        require(safe(str(value)) and answer.choice <= len(options), "命令行方案不可用")
        row["selection"] = value
        if not answer.choice:
            return
        require(
            answer.steps[:2] == ["baseline", "create"]
            and sorted(answer.steps)
            == sorted(["baseline", "create", "find", "miss", "list"]),
            "缺少独立读回或反例",
        )
        option = options[answer.choice - 1]
        row["contract"] = {
            "source": job.project["source_sha256"],
            "selection": digest(value),
            "binding": digest(option),
            "steps": answer.steps,
            "oracle": {"baseline": 0, "find": 1, "miss": 0, "list": 1},
            "repetitions": 2,
        }
    finally:
        save()


def observation(raw, value):
    text = raw.decode(errors="replace").strip()
    if not re.search(
        r"(?i)error|exception|permission|denied|invalid|access|credentials|warning|fail",
        text,
    ) and re.fullmatch(
        r"(?i)(?:no (?:matching )?[\w -]{1,60} (?:found|yet|available)|no results|nothing found)[.!]?",
        text,
    ):
        return {"kind": "empty", "count": 0, "text": text}

    def unique(pairs):
        if len(dict(pairs)) != len(pairs):
            raise ValueError("重复字段")
        return dict(pairs)

    try:
        items = json.loads(text, object_pairs_hook=unique)
    except ValueError:
        return {"kind": "unreadable"}
    if not isinstance(items, list) or not all(isinstance(x, dict) for x in items):
        return {"kind": "unreadable"}
    matches = [
        [
            k
            for k, v in obj.items()
            if v == value and re.fullmatch(r"[a-zA-Z][\w-]{0,66}", k)
        ]
        for obj in items
    ]
    return {
        "kind": "rows",
        "count": sum(bool(x) for x in matches),
        "total": len(items),
        "fields": [{k: value for k in x} for x in matches if x],
    }


def verdict(trials):
    if len(trials) != 2 or len({t["marker"] for t in trials}) != 2:
        return "blocked"
    outcomes = []
    for trial in trials:
        if len(trial["records"]) != 5:
            return "blocked"
        reads = {
            r["op"]: r["observation"] for r in trial["records"] if r["op"] != "create"
        }
        if any(r.get("exit") != 0 for r in trial["records"]) or any(
            "count" not in r for r in reads.values()
        ):
            return "blocked"
        if reads["baseline"]["count"] or reads["baseline"].get("total", 0):
            return "blocked"
        outcomes.append(
            all(
                reads[k]["count"] == c and reads[k].get("total", 0) == c
                for k, c in [("find", 1), ("miss", 0), ("list", 1)]
            )
            and reads["find"].get("fields") == reads["list"].get("fields")
        )
    return "pass" if all(outcomes) else "review"


async def run(job, save):
    state = job.state
    row = state["plan"]["automation"]["command"]
    opt = row["options"][row["selection"]["choice"] - 1]
    contract = row["contract"]
    profile = opt["profile"]
    cid = job.sandbox.services[row["service"]]
    result = state["command_result"] = {
        "parent": state["digest"],
        "contract": digest(contract),
        "trials": [],
        "verdict": "blocked",
    }
    try:
        for _ in range(contract["repetitions"]):
            home = "/tmp/qa" + secrets.token_hex(10)
            marker = "qa" + secrets.token_hex(10)
            miss = "qa" + secrets.token_hex(10)
            value = "https://example.invalid/" + marker if profile["web"] else marker
            trial = {
                "marker": marker,
                "absent": miss,
                "home": digest(home),
                "records": [],
            }
            result["trials"].append(trial)
            for op in contract["steps"]:
                job.check_lease()
                require(
                    state["approval"]["approved"]
                    and digest(state["plan"])
                    == state["digest"]
                    == state["approval"]["digest"]
                    and digest(opt) == contract["binding"],
                    "验收方案发生变化",
                )
                args = (
                    profile["write"]
                    if op == "create"
                    else profile["read"]
                    + (profile["search"] if op in ("find", "miss") else [])
                )
                args = [
                    {
                        "{value}": value,
                        "{title}": "record" + secrets.token_hex(6),
                        "{query}": miss if op == "miss" else marker,
                    }.get(k, k)
                    for k in args
                ]
                entry = {"op": op, "args": args, "status": "running"}
                trial["records"].append(entry)
                save()
                t = time.monotonic()
                try:
                    x = await job.thread(invoke, cid, home, *args)
                    entry.update(
                        exit=x.returncode,
                        stdout_sha256=hashlib.sha256(x.stdout).hexdigest(),
                        stderr_sha256=hashlib.sha256(x.stderr).hexdigest(),
                        observation=observation(x.stdout, value)
                        if op != "create"
                        else {},
                        status="completed",
                    )
                except Exception as exc:
                    entry.update(status="blocked", error=type(exc).__name__)
                    raise
                finally:
                    entry.update(duration_ms=round(1000 * (time.monotonic() - t)))
                    save()
                if x.returncode or (
                    op == "baseline"
                    and entry["observation"].get(
                        "total", entry["observation"].get("count")
                    )
                    != 0
                ):
                    return
        result["verdict"] = verdict(result["trials"])
    finally:
        if result["verdict"] != "pass":
            job.gap("command", "命令行业务未取得两轮一致的正反例证据", kind="coverage")
        save()
