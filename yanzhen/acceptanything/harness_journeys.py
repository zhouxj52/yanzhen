"""Schedule independent business plans, real observations and feedback in the workflow."""

from __future__ import annotations

import asyncio
import hashlib
import re
from collections import deque

from ..verifyagent.schema import now
from . import harness_agent as agent
from . import harness_normalize as normalize
from . import harness_coverage as coverage
from . import harness_goals as goals
from . import harness_inputs as fixtures
from . import harness_planner as planner
from . import harness_proof as proof
from . import harness_scope
from .harness_progress import Progress
from . import harness_reading as reading
from . import harness_retrieval as retrieval
from . import harness_tools as tools
from .harness_proof import digest, require


def hints(root, program, packages):
    from .harness_signatures import lookup

    items = lookup(root, program, packages)
    names = set(re.findall(r"[A-Za-z_]\w*", program))
    items.sort(
        key=lambda line: (
            not any(
                n in names
                for n in re.findall(r"[A-Za-z_]\w*", line.split("(")[0].split(".")[-1])
            )
        )
    )
    return tools.clean("\n".join(items))[:2400]


def discover(c):
    roots = {
        p.name
        for base in (c.root, c.root / "src")
        if base.is_dir()
        for p in base.iterdir()
        if p.name.isidentifier() and (p / "__init__.py").is_file()
    }
    roots.update(
        p.stem
        for base in (c.root, c.root / "src")
        if base.is_dir()
        for p in base.glob("*.py")
        if p.stem.isidentifier() and p.stem != "setup"
    )
    roots.difference_update({"test", "tests", "examples", "benchmarks", "conftest"})
    groups, report = reading.source_index(
        c.index.docs,
        c.inventory,
        c.examples,
        c.job.scope.report["obligations"],
        c.ledger.get("focus", ""),
        local_roots=sorted(roots),
    )
    from . import harness_declarations

    supplement = harness_declarations.attach(
        groups,
        c.index.docs,
        c.job.scope.report["obligations"],
        sorted(roots),
        c.root,
        c.ledger.get("focus", ""),
    )
    report["declarations"] = supplement
    report["packets"] = len(groups)
    if supplement["added"]:
        now_linked = {
            uid
            for group in groups
            for doc in group["documents"]
            for uid in doc["obligations"]
        }
        report["unlinked"] = [
            uid for uid in report["unlinked"] if uid not in now_linked
        ]
    ranks = {n: i for i, n in enumerate(c.ledger.get("priority", []))}
    cache = {}
    pages = {}
    components = {}
    obligations = {
        (o.get("path"), o.get("line"))
        for o in c.job.scope.report["obligations"]
        if o.get("origin") != "withheld"
    }
    from . import harness_access, harness_context

    from . import source_blocks
    indexes = {}
    withheld_paragraphs = set()
    extra_refs = set()
    withheld = {
        (o.get("path"), o.get("line"))
        for o in c.job.scope.report["obligations"]
        if o.get("origin") == "withheld"
    }
    for group in sorted(groups, key=lambda p: ranks.get(p["topic"], len(ranks))):
        refs = {}
        inputs = []
        usage = {}
        for doc in group["documents"]:
            path = doc["path"]
            if path not in cache:
                b = (c.root / path).read_bytes()
                cache[path] = (
                    hashlib.sha256(b).hexdigest(),
                    b.decode("utf-8-sig", errors="replace").splitlines(),
                )
            sha, lines = cache[path]
            if path not in components:
                components[path] = fixtures.discover(
                    path,
                    (c.root / path).read_bytes(),
                    sorted(roots),
                    lambda raw: (
                        not tools.SECRET.search(raw) and tools.clean(raw) == raw
                    ),
                )
            inputs.extend(components[path])
            for i, text in doc["lines"].items():
                n = int(i)
                require(
                    n >= 1 and lines[n - 1] == text and text == tools.clean(text),
                    "材料与原文不符",
                )
                refs[path, n] = dict(path=path, line=n, end=n, quote=text, sha256=sha)
            for s in doc["examples"]:
                if tools.clean(s) == s:
                    usage[s] = None
        if not refs:
            continue
        for extra in harness_context.enrich(
            list(refs.values()), cache, list(usage), tools.clean
        ):
            key = extra["path"], extra["line"]
            if key in refs or key in withheld or tools.SECRET.search(extra["quote"]):
                continue
            sha, lines = cache[extra["path"]]
            require(
                sha == extra["sha256"]
                and 0 < extra["line"] <= len(lines)
                and lines[extra["line"] - 1]
                == extra["quote"]
                == tools.clean(extra["quote"]),
                "补充材料与原文不符",
            )
            refs[key] = extra
            extra_refs.add(key)
        expanded=source_blocks.enrich(refs,cache,indexes,withheld,tools.clean,tools.SECRET)
        included={(r["path"],n) for r in expanded.values() for n in range(r["line"], r["end"]+1)}
        withheld_paragraphs.update(set(refs)-included)
        extra_refs.update(included-set(refs))
        refs=expanded
        if not refs:
            continue
        page = dict(
            scope_version=1,
            condition_version=1,
            reread_version=1,
            output_basis_version=1,
            topic=group["topic"],
            focus=group["focus"],
            sources=list(refs.values()),
            usage=list(usage),
            packages=sorted(roots),
        )
        page["inputs"] = list(fixtures.available(inputs).values())
        # Show boundaries of the original documents. Numeric IDs in the plan
        # remain stable across page navigation, unlike display line numbers.
        page["documents"] = {
            str(i): r["path"]
            for i, r in enumerate(page["sources"], 1)
            if i == 1 or page["sources"][i - 2]["path"] != r["path"]
        }
        imports = "\n".join(
            x.strip()
            for code in usage
            for x in code.splitlines()
            if x.strip().startswith(("from ", "import "))
        )
        page["signatures"] = hints(c.root, imports, page["packages"])
        from . import harness_signatures

        alternatives = [
            line
            for line in harness_signatures.lookup(
                c.root, imports, page["packages"], exported_alternatives=True
            )
            if tools.clean(line) == line and not tools.SECRET.search(line)
        ]
        if alternatives:
            page["alternative_imports"] = alternatives
        adjacent = harness_signatures.adjacent(
            c.root,
            page["topic"],
            page["packages"],
            " ".join(r["quote"] for r in page["sources"]),
            supplied=page["signatures"].splitlines(),
        )
        if adjacent:
            page["public_entries"] = [
                x
                for x in adjacent
                if tools.clean(x) == x and not tools.SECRET.search(x)
            ]
        page["registered"] = [
            i
            for i, r in enumerate(page["sources"], 1)
            if any((r["path"],n) in obligations for n in range(r["line"],r["end"]+1))
            and proof._has_statement(r["quote"])
        ]
        page["usage_paths"] = usage_paths(page, getattr(c, "queue", []))
        access = harness_access.scoped_hints(page, getattr(c, "queue", []))
        if access:
            page["access"] = [
                s for s in access if tools.clean(s) == s and not tools.SECRET.search(s)
            ]
        actions = harness_context.action_sources(page)
        if actions:
            page["actions"] = actions
        page["id"] = digest(page)
        pages[page["id"]] = page
    if extra_refs:
        report["context_lines"] = len(extra_refs)
        added = {
            o["id"]
            for o in c.job.scope.report["obligations"]
            if o.get("id")
            and o.get("origin") != "withheld"
            and (o.get("path"), o.get("line")) in extra_refs
        }
        report["unlinked"] = [
            oid for oid in report.get("unlinked", []) if oid not in added
        ]
    if withheld_paragraphs:
        report["withheld_fragments"]=len(withheld_paragraphs)
    return list(pages.values()), report


def work(page, focus="", line=None):
    return dict(
        id=digest([page["id"], focus]),
        topic=page["topic"],
        packet=page["id"],
        focus=focus,
        target=line,
        status="pending",
        turns=[],
        attempts=[],
        diagnostics=[],
    )


def unique_material(pages):
    """Read each physical clause once within a compatible package and input scope.

    A module that quotes a shared document supplies an additional operation
    path, not a second requirement. Keep different packages, goals and named
    fixture definitions apart. The model can still split distinct behaviours
    of one clause in a single decomposition.

    Split long source catalogues into independently addressable model turns.
    The page size is a context window, never a limit on corpus size.
    """
    catalogue = {}
    for pos, page in enumerate(pages):
        scope = (
            page["topic"].partition(".")[0],
            tuple(sorted(page.get("packages", ()))),
            page.get("focus", ""),
            tuple(sorted((x["name"], x["code"]) for x in page.get("inputs", ()))),
        )
        for i, ref in enumerate(page["sources"], 1):
            if not {"path", "line", "sha256"} <= ref.keys():
                # Non-repository inputs lack a stable physical location.
                return pages
            key = scope, ref["path"], ref["line"], ref["sha256"]
            row = catalogue.setdefault(key, [ref, []])
            require(row[0] == ref, "同一位置出现不同引文")
            row[1].append((pos, i))
    if not any(len(x[1]) > 1 for x in catalogue.values()) and all(
        len(p["sources"]) <= 32 and sum(len(r.get("quote",""))+32 for r in p["sources"]) <= 7600 for p in pages
    ):
        return pages
    buckets = {}
    for ref, matches in catalogue.values():
        # Prefer the page which registered this as an actual business clause.
        owner = min(
            matches,
            key=lambda u: (
                u[1] not in pages[u[0]].get("registered", ()),
                u[1] not in pages[u[0]].get("actions", ()),
                u[0],
            ),
        )[0]
        buckets.setdefault(owner, []).append((ref, matches))
    output = []
    for pos, original in enumerate(pages):
        refs = sorted(buckets.get(pos, []), key=lambda r: (r[0]["path"], r[0]["line"]))
        if (
            len(refs) == len(original["sources"])
            and len(refs) <= 32 and sum(len(r[0].get("quote",""))+32 for r in refs)<=7600
            and all(len(v) == 1 for _, v in refs)
        ):
            output.append(original)
            continue
        for chunk in harness_scope.windows(refs):
            page = dict(original)
            page.pop("id", None)
            page["sources"] = [x[0] for x in chunk]
            mapping = {
                (k, n): i for i, (_, matches) in enumerate(chunk, 1) for k, n in matches
            }
            owners = list(dict.fromkeys([pos, *(k for k, n in mapping)]))
            # The primary topic is a navigation hint. Retain every source's
            # other module links, including their import and invocation hints.
            links = {}
            for i, (_, matches) in enumerate(chunk, 1):
                for k, n in matches:
                    for name in (pages[k]["topic"], *(
                        name for name, numbers in pages[k].get("related_topics", {}).items()
                        if n in numbers
                    )):
                        if name != page["topic"]:
                            links.setdefault(name, set()).add(i)
            page.pop("related_topics", None)
            if links:
                page["related_topics"] = {name: sorted(v) for name, v in links.items()}
            for field in ("public_entries", "alternative_imports", "access"):
                combined = list(dict.fromkeys(x for k in owners for x in pages[k].get(field, ())))
                if combined:
                    page[field] = combined
            signatures = list(dict.fromkeys(pages[k].get("signatures","") for k in owners))
            if any(signatures):
                page["signatures"] = "\n".join(filter(None, signatures))
            for field in ("registered", "actions"):
                page[field] = sorted(
                    {i for (k, n), i in mapping.items() if n in pages[k].get(field, ())}
                )
            page["documents"] = {
                str(i): row["path"]
                for i, row in enumerate(page["sources"], 1)
                if i == 1 or page["sources"][i - 2]["path"] != row["path"]
            }
            page["usage"] = list(
                dict.fromkeys(
                    text for k in owners for text in pages[k].get("usage", [])
                )
            )
            page["usage_paths"] = list(
                {
                    x["case"]: dict(x, near=mapping[k, x["near"]])
                    for k in owners
                    for x in pages[k].get("usage_paths", [])
                    if (k, x["near"]) in mapping
                }.values()
            )
            page["inputs"] = list(
                fixtures.available(
                    [x for k in owners for x in pages[k].get("inputs", [])]
                ).values()
            )
            page["id"] = digest(page)
            output.append(page)
    require(
        sum(len(p["sources"]) for p in output) == len(catalogue), "有独立引文未分配"
    )
    return output


def register(c, pages, report, *, independent_goals=False, inventory_only=False):
    protocol = 6 if independent_goals else 5
    if independent_goals and pages:
        original_count = sum(len(p["sources"]) for p in pages)
        pages = unique_material(pages)
        for i, page in enumerate(pages):
            history = [
                n for n, r in enumerate(page["sources"], 1) if goals.historical(r)
            ]
            item = dict(page, basis_version=1, projection_version=1)
            if history:
                item["history_sources"] = history
            item.pop("id", None)
            pages[i] = dict(item, id=digest(item))
        pages.sort(key=lambda p: len(p.get("history_sources", [])) == len(p["sources"]))
        report = dict(
            report,
            source_references=original_count,
            unique_sources=sum(len(p["sources"]) for p in pages),
            packets=len(pages),
        )
    if not pages:
        return
    plan = c.job.state["automation"]["harness"]
    if not c.inventory:
        c.ledger.update(inventory=[], agenda=[], continuations={}, compiled=[])
        plan["design"] = digest(c.ledger)
    plan.update(
        version=6,
        journeys=dict(
            version=protocol,
            packets=[p["id"] for p in pages],
            reading=digest(report),
            **(
                {"alignment_version": 1, "supervision_version": 1}
                if independent_goals
                else {}
            ),
        ),
    )
    tasks = [] if inventory_only else [work(p) for p in pages]
    c.job.state["journeys"] = dict(
        version=protocol,
        packets=pages,
        reading=report,
        tasks=tasks,
        summary=proof.summarize(tasks),
        links=[],
    )


def retrieval_intent(query):
    """Compare concepts, ignoring punctuation and word order. Exact identifiers stay distinct."""
    return frozenset(re.findall(r"[a-z0-9_]+|[一-龥]+", query.casefold()))


def candidates(c, word, seen):
    found = []
    term = word.strip().casefold()
    parts = set(re.findall(r"[a-z0-9_]+|[一-龥]+", term))
    if not term or not parts:
        return found
    ranked = []
    for path, doc in c.index.docs.items():
        text = doc.casefold()
        if not any(x in text for x in parts):
            continue
        for number, line in enumerate(doc.splitlines(), 1):
            if line in seen:
                continue
            text = line.casefold()
            score = sum(x in text for x in parts)
            if score:
                ranked.append(
                    (-(len(parts) + 1 if term in text else score), path, number, line)
                )
    for _, path, number, line in sorted(ranked):
        if line not in seen and tools.clean(line) == line:
            seen.add(line)
            found.append([path, number, line])
            if len(planner.encode(found)) > 3000:
                break
    return found


def fixture_hints(page):
    # Source stays in the sealed packet. Never supply callback return values
    # as expected outcomes.
    import ast

    visible = []
    for item in page.get("inputs", []):
        definition = ast.parse(item["code"]).body[-1]
        api = [ast.unparse(definition).splitlines()[0]]
        if isinstance(definition, ast.ClassDef):
            for method in definition.body:
                if isinstance(method, (ast.FunctionDef, ast.AsyncFunctionDef)) and (
                    method.name == "__init__" or not method.name.startswith("_")
                ):
                    api.append(
                        ("async " if isinstance(method, ast.AsyncFunctionDef) else "")
                        + method.name
                        + "("
                        + ast.unparse(method.args)
                        + ")"
                    )
        visible.append(" ".join(api))
    return visible


def usage_paths(page, plans, focus=""):
    """Recover documented multi-step calls, never their results or assertions."""
    import ast

    positions = {}
    for i, src in enumerate(page["sources"], 1):
        if src.get("path") and type(src.get("line")) is int:
            positions.setdefault(src["path"], []).append((src["line"], i))
    words = set(re.findall(r"[A-Za-z][A-Za-z0-9_]+", focus))
    routes = {}
    for case in plans:
        ref = case.get("source", {})
        goal = case.get("goal") or {}
        doc = positions.get(ref.get("path"))
        if not doc or not goal.get("operations") or goal.get("topic") != page["topic"]:
            continue
        first = goal.get("start")
        if type(first) is not int:
            continue
        delta, position = min((abs(n - first), pos) for n, pos in doc)
        if delta > 25 and not words.intersection(
            re.findall(r"[A-Za-z][A-Za-z0-9_]+", " ".join(goal["operations"]))
        ):
            continue
        code = case["program"]
        try:
            tree = ast.parse(code)
            if any(
                isinstance(
                    n,
                    (
                        ast.Assert,
                        ast.Raise,
                        ast.If,
                        ast.IfExp,
                        ast.Compare,
                        ast.While,
                        ast.For,
                        ast.Try,
                    ),
                )
                for n in tree.body
            ):
                continue
            defs = [
                n
                for n in tree.body
                if isinstance(n, (ast.FunctionDef, ast.ClassDef, ast.AsyncFunctionDef))
            ]
            if not set(n.name for n in defs).issubset(
                fixtures.available(page.get("inputs", []))
            ):
                continue
            tree.body = [n for n in tree.body if n not in defs]
            if not tree.body or not isinstance(tree.body[-1], ast.Expr):
                continue
            # Remove prints, comments, and any documented expected output.
            for n in tree.body:
                if (
                    isinstance(n, ast.Expr)
                    and isinstance(n.value, ast.Call)
                    and isinstance(n.value.func, ast.Name)
                    and n.value.func.id == "print"
                ):
                    n.value = ast.Tuple(n.value.args, ast.Load())
            snippet = ast.unparse(tree)
            if (
                len(snippet) > 2600
                or snippet in page.get("usage", [])
                or coverage.external(snippet)
                or tools.clean(snippet) != snippet
                or tools.SECRET.search(snippet)
            ):
                continue
            keys = set(re.findall(r"[A-Za-z][A-Za-z0-9_]+", snippet))
            rank = (
                -len(words & keys),
                not bool(defs),
                -min(len(goal["operations"]), 6),
                delta,
                len(snippet),
            )
            routes[(rank, case["id"])] = dict(
                case=case["id"], near=position, usage=snippet
            )
        except (
            SyntaxError,
            ValueError,
            AttributeError,
            IndexError,
            TypeError,
            RecursionError,
        ):
            continue
    selected = []
    remaining = 2600
    for _, item in sorted(routes.items()):
        if len(item["usage"]) > remaining:
            continue
        selected.append(item)
        remaining -= len(item["usage"])
    return selected


def payload(page, t):
    data = planner.payload(page, t["focus"])
    # Rank model-facing usage only. Unabridged usage stays available in
    # the source packet for lookup and independent evidence verification.
    if sum(map(len, data["usage"])) > 5800:
        topic = t.get("focus") or " ".join(x["quote"] for x in page["sources"])
        tokens = set(re.findall(r"[a-zA-Z_]\w+", topic))
        available = sorted(
            data["usage"],
            key=lambda x: -len(tokens.intersection(re.findall(r"[a-zA-Z_]\w+", x))),
        )
        data["usage"] = []
        for text in available:
            if sum(map(len, data["usage"])) + len(text) <= 5800:
                data["usage"].append(text)
    # Global priority is for scheduling, not an extra requirement for each module.
    data.pop("priority", None)
    data["signatures_for_usage_only"] = page.get("signatures", "")
    if page.get("related_topics"):
        data["related_modules_for_usage_only"] = list(page["related_topics"])
    if page.get("public_entries"):
        data["other_public_entries_for_usage_only"] = "\n".join(page["public_entries"])[
            :2600
        ]
    if page.get("alternative_imports"):
        data["import_hints"] = page["alternative_imports"]
        data["import_policy"] = (
            "左侧文档中的子模块未在当前版本定位。右侧为同一包明确公开的同名入口。"
            "新用例优先尝试右侧导入，保留文档原有构造方法和输入。"
            "导入方式不作为结果依据，不代表旧路径可用。"
        )
    if page.get("history_sources"):
        data["version_scope"] = {
            "historical_lines": page["history_sources"],
            "rule": "这些编号来自升级或历史资料。旧版行为不能作为当前承诺。优先用其它编号的现行规范；无现行依据时只列出版本适用性缺口。",
        }
    if page.get("documents"):
        data["sections"] = page["documents"]
    if page.get("inputs"):
        data["document_inputs"] = fixture_hints(page)
    if page.get("usage_paths"):
        data["call_sequences_only"] = [x["usage"] for x in page["usage_paths"]]
    if page.get("access"):
        data["access_for_usage_only"] = page["access"]
    if page.get("scope_version")==1:
        data["required_observations"]={str(n):dict(subject=harness_scope.named_subject(r),
            explicit_outputs=list(harness_scope.obligations(r["quote"])))
            for n,r in enumerate(page["sources"],1)
            if harness_scope.named_subject(r) or any(harness_scope.obligations(r["quote"]))}
        data["observation_policy"]="从原文逐项检查适用条件。required_observations 为提醒，不提供独立依据。确认实测入口属于所述组件，直接读取结果而非仅检查字段存在。"
        data["subjects"]={str(n):r["section"] for n,r in enumerate(page["sources"],1) if r.get("section")}
        data["coverage_rule"]="逐段登记，每个可用编号都必须出现在 primary、also 或含具体理由的 excluded 中。优先级、环境、工具限制均不能作为排除原因。标题所指的组件必须实际参与，近似入口不能替代。具体条件、反向行为与结果均需保留。"
    elif page.get("registered"):
        data["candidate_clauses"] = page["registered"]
    if page.get("actions"):
        data["action_sources"] = page["actions"]
    if t.get("target"):
        data["required_source"] = t["target"]
        data["target_quote"] = page["sources"][t["target"] - 1]["quote"]
        data["instruction"] = "只核对此前拆出的独立业务，以原文为准，不必重复拆分。"
    return data


def design(
    got,
    page,
    previous=None,
    *,
    observation=None,
    additional_usage=(),
    version=3,
    objective=None,
):
    if previous:
        require(set(got) == {"program"}, "仅可修正程序")
        got = {k: previous[k] for k in ("title", "why", "checks")} | got
    spec = proof.bind(
        got,
        page,
        previous,
        observation=observation,
        objective=objective,
        additional_usage=additional_usage,
        version=version,
    )
    program = spec["program"]
    tools.check_program(program)
    require(
        coverage.offline_inputs(program)
        if version >= 6
        else not coverage.external(program),
        "不可访问外部服务，请选取文档中的离线路径",
    )
    helpers = {"response_flags", "callback_count"} if version >= 6 else set()
    missing = sorted(
        set(coverage.missing(program)) - set(spec.get("inputs", {})) - helpers
    )
    require(not missing, "缺少定义 " + ", ".join(missing))
    return spec


def readout_hint(spec, obs):
    """Show a repair to the model only if the existing rule admits one path.

    Never substitute an answer, another field or a probe. The model still has
    to review, issue a program and submit to bind() before a fresh execution.
    """
    import ast

    hint = obs.get("usage_shape")
    if (
        spec.get("protocol") not in (4, 5, 6)
        or not hint
        or obs.get("error") not in {"AttributeError", "KeyError", "TypeError"}
        or "value" in obs
        or "raw" in obs
    ):
        return None
    result = ast.parse(spec["program"]).body[-1].value
    if not isinstance(result, ast.Dict):
        return None
    for key, node in zip(result.keys, result.values, strict=True):
        if not isinstance(key, ast.Constant) or key.value != hint["output"]:
            continue

        def visit(shape, prefix):
            if not isinstance(shape, dict) or shape.get("kind") not in (
                "object",
                "mapping",
            ):
                return
            for name, child in shape.get("fields", {}).items():
                if not tools._public_hint(name):
                    continue
                sub = (
                    ast.Attribute(prefix, name, ast.Load())
                    if shape["kind"] == "object"
                    else ast.Subscript(prefix, ast.Constant(name), ast.Load())
                )
                if proof._same_member_unwrapped(key.value, node, sub, obs, version=4):
                    yield ast.unparse(sub)
                yield from visit(child, sub)

        root = hint.get("root")
        if not tools._public_hint(root):
            return None
        paths = list(visit(hint.get("shape"), ast.Name(root, ast.Load())))
        if len(paths) == 1:
            return dict(output=key.value, before=ast.unparse(node), after=paths[0])
    return None


def review_body(page, a, used):
    spec = a["spec"]
    data = dict(
        title=spec["title"],
        why=spec["why"],
        program=spec["program"],
        checks=spec["checks"],
        sources={
            str(q["line"]): page["sources"][q["line"] - 1]["quote"]
            for q in spec["checks"]
        },
        verdict=a["verdict"],
        errors=a["reasons"],
        actual=tools.clean(planner.encode(a["observed"].get("value"))[:2300]),
        controls_ok=a["evaluation"]["controls_ok"],
        reading_policy="程序已执行，不能用实际结果修改期望。只在原文条件与实际步骤完全相符时确认。",
    )
    if a["verdict"] == "fail":
        data["difference_schema"] = {
            "type": "array", "items":{"type":"integer","minimum":1,"maximum":len(spec["checks"])},
            "instruction":"differences 只允许由严格递增的整数构成。每个整数表示独立核对后确认不同的检查编号。不得填对象，理由单独写入 reason。",
        }
    obs = a["observed"]
    if spec.get("protocol") in (4, 5, 6):
        data["checks_observed"] = [
            {
                "key": r["rule"]["left"],
                "operator": r["rule"]["op"],
                "outcome": r["verdict"],
                "reason": r.get("reason", ""),
            }
            for r in a["evaluation"]["rows"]
        ]
        if page.get("access"):
            data["access_for_usage_only"] = page["access"]
        if "value" in obs and not obs.get("error"):
            data["reading_policy"] = (
                "已经获得真实读数，不能用实测值修改预期、改取字段或猜测缺少 await。请逐项核对原文、比较操作与读数的类型。检查方法有误用 review，明确按规则不符时可 accept 保留差异。"
            )
    if (
        spec.get("protocol") in (4, 5, 6)
        and obs.get("error") == "TypeError"
        and not {"raw", "value", "operation_error"}.intersection(obs)
    ):
        bound = (
            goals.bind_receiver(spec["program"], obs, page["packages"])
            if spec.get("protocol") == 6
            else None
        )
        if bound:
            data["receiver_repair"] = bound
            data["reading_policy"] = (
                "类方法调用缺少实例，可选择 repair，按 receiver_repair 只在原方法前补无参实例，保留方法、输入和读数。"
            )
        elif obs.get("await_error"):
            data["await_error"] = obs["await_error"]
            data["reading_policy"] = (
                "已定位调用返回后对同步结果执行 await 的错误。请选择 repair，"
                "只去掉该位置的 await，保留所有调用、参数、其他等待和读数。"
            )
        elif ".__init__() missing" in str(obs.get("detail", "")):
            data["reading_policy"] = (
                "核对报错的构造调用是否只用于准备会话或上下文。若是，可选择 repair，"
                "查找文档中同包创建同类前置状态的无参函数。不得改动业务操作与读数。"
            )
    if spec.get("protocol") == 6 and a.get("verdict") == "blocked":
        from . import harness_setup

        choices = harness_setup.initialization_choices(
            spec["program"], obs, page.get("usage", []), page.get("packages", [])
        )
        if choices:
            data["documented_initialization"] = choices
            data["reading_policy"] = (
                "当前错误对应缺失的前置条件。文档有初始化示例，构造器已被实际调用。"
                "核对目标，适用时选择 repair，按 after 指明的位置插入初始化步骤。"
                "保留原始操作、输入和检查。暂时不能判为产品缺陷。"
            )
    if "usage_shape" in obs:
        data["usage_shape"] = obs["usage_shape"]
        recovery = readout_hint(spec, obs)
        if recovery:
            data["same_field_repair"] = recovery
            data["reading_policy"] = (
                "取值异常，原字段只有一条匹配路径。若原文支持该字段且验收目标不变，"
                "请选择 repair 并说明理由。若业务依据不支持，请保留 review。"
            )
    if obs.get("missing_readouts"):
        data["missing_readouts"] = obs["missing_readouts"]
        data["reading_policy"] = (
            "原字段不存在，无法得到读数。保留 review，不能把缺字段视为空值或切换到其他字段。"
        )
    if "operation_error" in obs:
        data["operation_error"] = obs["operation_error"]
    data["operations"] = list(
        e["function"].rsplit(":", 1)[-1]
        for e in a["observed"].get("journal", {}).get("events", [])
        if e.get("direct") and e.get("function")
    )
    if page.get("scope_version")==1:
        issues=harness_scope.objections(spec["sources"],spec["checks"],obs,spec["program"])
        if issues:
            data["scope_gaps"]=issues
            data["scope_policy"]="执行对象或必要结果有缺失。保留原文和预期，用 next 与 next_line 登记缺失部分对应的具体补验目标，不能改为确认。"
            data["scope_sources"]=list(dict.fromkeys(c["line"] for c in spec["checks"]))
    data["unverified"] = {
        str(i): r["quote"] for i, r in enumerate(page["sources"], 1)
        if i not in used or i in data.get("scope_sources",())
    }
    return data


def execution_mode(attempts):
    # The initial program with await ran inside an event loop. Keep that
    # context on every retry even if the sole failing await was removed.
    return (
        "loop-journey"
        if any(a["observed"].get("await_error") for a in attempts)
        else "journey"
    )


def finish(t, version=2, page=None, *, nullable=False):
    if version >= 6:
        t["coverage"] = proof.business_record(t, page, nullable=nullable)
        if "alignment" in t:
            t["coverage"] = goals.apply_alignment(
                t["coverage"],
                t["attempts"][-1],
                t["alignment"],
                proof.decode,
                t.get("alignment_addendum"),
            )
    a = t["attempts"][-1] if t["attempts"] else None
    t["verdict"] = proof.final(
        a, t.get("review"), version=version, record=t.get("coverage")
    )
    t["status"] = proof.status(t["verdict"])
    if not a and not t.get("gap"):
        t["gap"] = "未提出可执行的独立判断"
    t["receipt"] = digest(t)


def failure_key(reason):
    family = reason.split("；", 1)[0]
    family = re.sub(
        r"^\S+ (?=需要来自项目公开调用|缺少对应项目实际调用|的原始读数)", "", family
    )
    return re.sub(r"\d+", "#", family)


def request_config(c, task, *, alignment_slot="alignment"):
    def started(row):
        # Alignment runs in a different conversation and has no row in
        # task.turns. Persist its request without counting it twice.
        if row.get("purpose") == "alignment":
            task[alignment_slot] = row
        j = c.job.state["journeys"]
        j["summary"] = proof.summarize(j["tasks"])
        c.progress()

    return {**c.config, "on_request": started}


async def handle(c, model, t, page, policy, used, seen_cases):
    autonomy = policy.get("journeys", {}).get("agent")
    recoverable = (autonomy or {}).get("version") == 3
    image = policy.get("image") if policy.get("strategy") != "build" else None
    scoped = bool((autonomy or {}).get("reference_search"))
    active_profile = policy.get("strategy") if image else None
    active_python = (autonomy or {}).get("initial_python")
    execution_root = getattr(c, "probe_source", None)
    original_sources = len(page["sources"])
    selected = (autonomy or {}).get("selected", [])
    tried_images = {image} if image else set()
    act = "plan"
    data = payload(page, t)
    pending_feedback = {}
    seen = set()
    retrieved = set()
    searches = set()
    supervised = policy.get("journeys", {}).get("supervision_version") == 1
    nullable = (
        "lookup"
        if policy.get("journeys", {}).get("agent", {}).get("version") in (2, 3)
        else supervised
    )
    config = request_config(c, t) if supervised else c.config
    progress = Progress()
    warned = False
    # Keep the first binding and prior feedback, not a growing instruction
    # replayed after every search.
    goal_instruction = "只验证 initial_goal。至少一个 checks.line 使用 required_source。优先使用真实入口和可区分的输入。无可行入口时先 explore 或 read。"

    def stop_cycle(reason):
        t["diagnostics"].append(
            dict(turn=len(t["turns"]) - 1, intervention="stop", reason=reason)
        )
        t["gap"] = reason

    prior = None
    examples = set()
    v6 = c.job.state["journeys"]["version"] >= 6
    aim = None
    probes = set()
    shared = []
    explored_paths = set()
    found_routes = set()
    failed_imports = {}
    current_lines = [
        n
        for n in agent.reference_lines(data.get("sources", {}))
        if not scoped or n not in page.get("history_sources", [])
    ]
    if v6 and not t.get("parent") and len(page["sources"]) > 1 and not t["turns"]:
        t["status"] = "plan"
        if not supervised:
            c.progress()
        catalogue = {
            k: data[k]
            for k in (
                "topic",
                "related_modules_for_usage_only",
                "sources",
                "candidate_clauses",
                "subjects",
                "coverage_rule",
                "action_sources",
                "version_scope",
                "sections",
            )
            if k in data
        }
        row = await planner.invoke(
            model,
            config,
            t,
            "plan",
            dict(
                catalogue,
                goal_protocol=6,
                decompose=True,
                **(
                    {
                        "eligible_source_numbers": current_lines,
                        "reference_policy": "原文编号固定。标题、签名、导航、历史迁移条款都不能证明当前版本的结果。只从 eligible_source_numbers 选择有现行行为依据的条款，完整保留业务前提、动作和结果。没有依据请返回 primary 为 null 和排除原因。",
                        "analysis": "面向调用者的缺省行为、生命周期、边界和新状态都可以是验收目标。说明可在发起真实操作后如何从外部观察，禁止从内部配置回读。原文没有承诺时再排除。",
                    }
                    if autonomy
                    else {}
                ),
            ),
        )
        second = harness_scope.reread_request(t, page, proof.decode, proof._has_statement)
        if second:
            await planner.invoke(model, config, t, "plan", second)
        if row["status"] != "returned":
            # Do not resubmit an uncertain request. A separate design call
            # can still operate on available independent sources.
            t["diagnostics"].append(
                dict(turn=0, reason="需求拆分没有获得有效结果 " + row["reason"])
            )
            data["instruction"] = (
                "拆分结果不可用。独立设计可运行的主目标，其余独立目标请在 also 中按 line 和 goal 逐个登记。"
            )
    if autonomy:
        # A decomposition call can take longer than the entire old wall-clock
        # watchdog. It cannot supply execution feedback.
        progress = Progress()
    initial = goals.intent(t, page, proof.decode) if v6 else None
    catalogue_notes = None
    draft = None
    if autonomy and t["turns"] and t["turns"][0].get("purpose") == "decomposition":
        first = t["turns"][0]
        if first.get("status") == "returned":
            try:
                draft = proof.decode(first["answer"])
                if isinstance(draft, dict) and not initial:
                    catalogue_notes = draft.get("excluded")
            except (ValueError, TypeError, RecursionError):
                pass
    if scoped and not t.get("parent") and draft is not None:
        if (
            first.get("status") == "returned"
            and not initial
            and isinstance(catalogue_notes, list)
            and catalogue_notes
            and isinstance(draft, dict)
            and draft.get("primary", "missing") is None
            and not draft.get("also")
            and (
                all(goals.historical(r) for r in page["sources"])
                or {
                    n
                    for n, row in enumerate(page["sources"], 1)
                    if not goals.historical(row) and proof._has_statement(row["quote"])
                }
                <= {
                    x.get("line")
                    for x in catalogue_notes
                    if isinstance(x, dict) and type(x.get("line")) is int
                }
            )
            and all(
                type(row) is dict
                and type(row.get("line")) is int
                and 1 <= row["line"] <= len(page["sources"])
                and isinstance(row.get("reason"), str)
                and row["reason"].strip()
                for row in catalogue_notes
            )
        ):
            reopened, _, unreviewed = harness_scope.second_reading(t, page, proof.decode, proof._has_statement)
            if reopened or unreviewed:
                t["gap"] = "首次拆分未生成主目标。补充目标和待核条款按原文分别登记。"
                return
            # Respect a model's explicit withdrawal. Never equate a lack of
            # criteria with a passing or completed business check.
            t["gap"] = (
                "模型未从本组原文识别出可独立验收的现行依据。"
                + tools.clean(catalogue_notes[0]["reason"])[:240]
            )
            return
    if v6 and t.get("parent"):
        for task in c.job.state["journeys"]["tasks"]:
            if task["packet"] != t["packet"] or not task.get("receipt"):
                continue
            a = task["attempts"][-1] if task["attempts"] else None
            error = (a or {}).get("observed", {}).get("error")
            if task.get("gap") or error or task["id"] == t["parent"]:
                shared.append(
                    dict(
                        parent=task["id"],
                        focus=task["focus"],
                        reason=task.get("gap"),
                        error=error,
                        setup=a["spec"]["program"] if a else None,
                    )
                )
        if shared:
            t["prerequisites"] = [x["parent"] for x in shared]

    async def probe_program(code, source):
        require(
            aim or (autonomy and initial),
            "探索前先固定 aim，包括 when、then、risk、wrong",
        )
        if autonomy:
            code = normalize.result_expression(code)
        require(
            image,
            "尚无可执行的隔离环境。可以通过 prepare 申请 runtime 或 full。",
        )
        tools.check_program(code)
        goals.inspect_probe(code, page["packages"])
        require(
            coverage.offline_inputs(code),
            "探索仅可使用离线输入。不同来源改用 https://example.org 和 https://example.net 两个保留域名，不得导入网络客户端或访问网络"
            if autonomy
            else "探索仅可使用离线输入",
        )
        import ast

        parsed = ast.parse(code)
        if autonomy:
            proof.validate_readouts(parsed.body)
        key = digest(ast.dump(parsed))
        require(key not in probes, "探索没有新增信息，须改用正式计划或报告缺口")
        probes.add(key)
        probe = dict(
            source=source,
            task=t["id"],
            turn=len(t["turns"]) - 1,
            program=code,
            image=image,
            snapshot=policy["snapshot"],
            started=now(),
        )
        observation = await c.job.thread(
            tools.observe, execution_root, image, code, "journey"
        )
        probe.update(finished=now(), observed=observation)
        probe["receipt"] = digest(probe)
        t.setdefault("probes", []).append(probe)
        if (
            autonomy
            and len(t["probes"]) > 1
            and progress.transition(t["probes"][-2]["observed"], observation)
        ):
            t["diagnostics"].append(
                dict(
                    turn=probe["turn"],
                    intervention="resume",
                    reason="试调已越过原先的执行错误",
                )
            )
        elif supervised and not progress.observe(code, observation):
            t["diagnostics"].append(
                dict(turn=probe["turn"], intervention="act", reason="探索结果未变化")
            )
        if feedback := goals.import_feedback(
            code, observation, c.job.state["journeys"]["packets"], page["packages"]
        ):
            failed_imports[(feedback["module"], feedback["name"])] = feedback
        return observation

    async def look_up(request):
        pages = c.job.state["journeys"]["packets"]
        if len(pages) <= 1:
            return []
        hints = await asyncio.to_thread(
            retrieval.supplement, page, pages, request, examples
        )
        if hints:
            t["diagnostics"].append(dict(turn=len(t["turns"]) - 1, related_usage=hints))
        return [h["usage"] for h in hints]

    async def recover_usage(code):
        matches = await asyncio.to_thread(
            agent.related, page, c.job.state["journeys"]["packets"], code, examples
        )
        if matches:
            t["diagnostics"].append(
                dict(turn=len(t["turns"]) - 1, related_usage=matches)
            )

    async def find_route(query):
        if not v6:
            return []
        query = " ".join(
            [query, (initial or {}).get("goal", ""), data.get("target_quote", "")]
        )
        hints = await asyncio.to_thread(
            retrieval.public_routes,
            page,
            c.job.state["journeys"]["packets"],
            query,
            found_routes,
        )
        if hints:
            t["diagnostics"].append(dict(turn=len(t["turns"]) - 1, public_routes=hints))
        return [line for hint in hints for line in hint["entries"]]

    while True:
        if (
            supervised
            and (act == "plan" or autonomy and act == "repair")
            and t["turns"]
        ):
            if (
                (autonomy and (progress.no_entry_progress or progress.no_observation()))
                or progress.overdue()
                or autonomy
                and progress.stalled()
                or autonomy
                and progress.inference >= 180
                and progress.request_action
            ):
                if warned:
                    stop_cycle(
                        "已切换到执行优先模式，仍未获得新的调用观测。保留原目标与最近一次退回依据。"
                    )
                    return
                progress.request_action = warned = True
                t["diagnostics"].append(
                    {
                        "turn": len(t["turns"]) - 1,
                        "intervention": "act",
                        "reason": "近期观察没有推进，直接提交完整方案或说明阻塞"
                        if autonomy
                        else "连续三分钟没有新的调用观测",
                    }
                )
            else:
                warned = False
        t["status"] = act
        if not supervised:
            c.progress()
        if v6:
            data["goal_protocol"] = 6
            if aim:
                data["already_frozen"] = aim
            if initial:
                data["initial_goal"] = initial["goal"]
                data["required_source"] = initial["line"]
                data["target_quote"] = page["sources"][initial["line"] - 1]["quote"]
                if autonomy and not aim:
                    data["trial_policy"] = (
                        "试调只确认操作方法。execute 时必须为原始完整业务而非试调操作给出 aim 和能判错的 wrong。"
                    )
            elif t.get("focus"):
                data["initial_goal"] = t["focus"]
            if initial and act=="plan" and page.get("scope_version")==1:
                source=page["sources"][initial["line"]-1]
                if measure := harness_scope.dispatch_evidence(source["quote"]):
                    data["dispatch_evidence"] = measure
                if any(harness_scope.obligations(source["quote"])):
                    data["behavior_evidence"]=(
                        "响应状态和响应头须来自实际处理过请求的结果。"
                        "只构造对象会漏掉发送和分派阶段。可查项目的进程内客户端调用示例。"
                        "验证重定向的第一份响应时禁止自动跟随。"
                        "验证处理方法被调用时用 callback_count(调用返回对象,类名.方法名)，"
                        "单独核对调用次数。不能用自行设置的响应体或默认成功码证明调用。"
                    )
            if act == "plan" and initial:
                if not data.get("instruction", "").startswith(goal_instruction):
                    data["instruction"] = goal_instruction + data.get("instruction", "")
                if supervised:
                    data["planning_contract"] = (
                        "先核对目标所需输入、触发动作、完整结果分别由哪条原文支持。功能概述不能单独证明详细字段。"
                        "对同一目标可同时引用多条具体依据。调用示例只帮助准备输入和操作。"
                        "明确区分业务成功与固定状态字符串。不能导入外部模块、在程序内自行实现被验收的行为。"
                        "条件缺失时精确说明哪项前提无法满足，禁止删减结果换取通过。"
                    )
                if data.get("other_public_entries_for_usage_only"):
                    tokens = set(
                        re.findall(
                            "[a-zA-Z_]{3,}",
                            (initial["goal"] + " " + data["target_quote"]).lower(),
                        )
                    )
                    entries = sorted(
                        page["public_entries"],
                        key=lambda q: -sum(1 for k in tokens if k in q.lower()),
                    )
                    data["other_public_entries_for_usage_only"] = "\n".join(entries)[
                        :2600
                    ]
            if act == "plan" and failed_imports:
                data["failed_imports"] = list(failed_imports.values())
                data["import_policy"] = (
                    "同一隔离环境已在导入处中断，后面的语句没有运行。请先修正 failed_imports 的导入。alternatives 仅为本仓库其他文档示例中的调用入口，先用 explore 复核。不得更改目标或把示例用作判断依据。"
                )
            if act == "plan" and data.get("error"):
                data["permitted_recovery"] = goals.remedy(data["error"])
                if "except " in data.get("previous", ""):
                    data["permitted_recovery"] = (
                        "删除 try/except，让原操作直接触发异常，明确约定的异常用 raises 判据。不得把 raised 或 returned 当作实际业务值比较。"
                        + (data["permitted_recovery"] or "")
                    )
            if shared and act == "plan":
                data["setup_history_not_basis"] = shared
                data["preparation"] = (
                    "每次运行从空状态开始。先补全公共依赖和初始化，不能借用上次的运行状态或答案。"
                )
        if autonomy and act in ("plan", "repair"):
            # Keep the model's own operations and failure reasons visible after
            # a change of tool, including lookup after unsuccessful execution.
            data["attempt_history"] = agent.history(t)
            if pending_feedback.get("action") == act and not data.get("next_attempt"):
                data["last_rejected_plan"] = pending_feedback
            missing = proof.missing_members(t.get("probes", []), image)
            data.pop("missing_members", None)
            data.pop("entry_repair", None)
            if missing:
                data["missing_members"] = missing
                data["entry_repair"] = (
                    "近期试调中这些对象没有相应成员。核实公开签名和实际用法，"
                    "改用文档确认存在的入口。对象状态或环境改变后可重试。"
                    "相同调用失败时不得猜测下一个方法名或删减业务目标。"
                )
            if recoverable:
                data["environment_options"] = {
                    "active": active_profile or "missing",
                    "python": active_python,
                    "runtimes": autonomy.get("runtimes", []),
                    "runtime_policy": "若原文或真实异常指明最低版本，可用 prepare 选择满足要求的 python、profile 和 extras。只改变环境，继续执行原目标。",
                    "attempts": [
                        {
                            k: v[k]
                            for k in ("profile", "extras", "python", "error")
                            if k in v
                        }
                        for v in t.get("environments", ())
                    ],
                    "policy": "缺少基础运行环境时先用 prepare 选择 runtime 和所需依赖组。依赖组来自 available_extras。可选 full 加载项目声明的测试依赖。已具备所需运行条件时直接执行。",
                }
            if act == "plan":
                if len(page["sources"]) > original_sources:
                    data["linked_sources_start"] = original_sources + 1
                    data["linked_policy"] = (
                        "新增编号是其他文档原文，仅可补充同一业务的前提和可核验结果，不得替换已确定的目标。"
                    )
                data["eligible_source_numbers"] = [
                    n
                    for n in agent.reference_lines(data.get("sources", {}))
                    if not scoped or n not in page.get("history_sources", [])
                ]
                if catalogue_notes:
                    data["prior_exclusions"] = catalogue_notes
                    data["reconsider"] = (
                        "先核对自己的排除原因。只有在原文确实给出可观察结果时才提交完整业务，不能将用法说明或试调值当作判据。找不到独立依据时用 defer 具体说明。"
                    )
                if data.get("required_source") and len(data.get("sources", {})) > 1:
                    data["citation_policy"] = (
                        "重点核对 target_quote 与 initial_goal，其余原文可补充前提和结果。仅保留能由独立原文或输入样本证明的检查。"
                    )
                if not data["eligible_source_numbers"]:
                    data["reference_gap"] = (
                        "本组缺少现行行为条款。可以通过 lookup 补查其他文档。没有适用原文时调用 defer，不进行无依据的试调。"
                    )
            if examples:
                data["related_usage"] = sorted(examples)
            data.update(
                autonomous=True,
                conclude=bool(progress.request_action),
                available_extras=autonomy["extras"],
                installed_extras=selected,
            )
            if act == "repair":
                data["usage"] = page["usage"] + sorted(examples)
        if (
            supervised
            and (act == "plan" or autonomy and act == "repair")
            and progress.request_action
        ):
            data["instruction"] = (
                "保留 initial_goal 与原始引用。检索或探索未产生新的可用操作。停止检索，使用已有公开入口，直接提交带独立判断的 program。"
                "确需已声明的可选依赖可调用 prepare。无法完成原目标则用 defer 说明缺失条件。不得删减目标。"
            )
        if autonomy:
            import time

            started = time.monotonic()
        row = await planner.invoke(model, config, t, act, data)
        if autonomy:
            progress.inference_finished(started)
        if row["status"] != "returned":
            if (
                v6
                and (act == "plan" or autonomy and act == "repair")
                and row["status"] == "invalid"
                and "invalid" not in seen
            ):
                seen.add("invalid")
                data = {
                    **data,
                    "format_feedback": (
                        "工具返回的结构不完整。精简说明，保留输入、动作和全部结果检查。一次仅提交一个完整工具调用。"
                        if "Unterminated string" in row["reason"] or "Expecting" in row["reason"]
                        else row["reason"]
                    )
                    + "。保留已指定的业务目标。仅使用虚构的离线数据，勿在答复中包含凭据或敏感字段赋值。"
                    "返回简洁 JSON，无法离线验证则说明缺口。",
                }
                continue
            t["gap"] = row["reason"]
            return
        got = None
        try:
            got = proof.decode(row["answer"])
            if act == "plan" and c.job.state["journeys"]["version"] >= 3:
                got.pop("also", None)
            if (
                v6
                and act == "plan"
                and goals.valid(got.get("aim"))
                and aim is None
                and not (
                    autonomy and initial and "explore" in got and "program" not in got
                )
            ):
                aim = got["aim"]
            if (
                autonomy
                and act in ("plan", "repair")
                and "extras" in got
                and set(got) <= {"extras", "profile", "python"}
            ):
                require(image or recoverable, "没有可复试的基础环境")
                require(
                    "profile" not in got or got["profile"] in ("runtime", "full"),
                    "未知依赖环境",
                )
                require(
                    "python" not in got
                    or ("profile" in got and type(got["python"]) is str),
                    "切换版本需要指定依赖环境和 Python 版本",
                )
                entry = await agent.provision(
                    c,
                    t,
                    policy,
                    got["extras"],
                    selected,
                    got.get("profile"),
                    got.get("python"),
                )
                if "image" in entry:
                    selected, image = entry["extras"], entry["image"]
                    active_profile = entry.get("profile", "full")
                    active_python = entry.get("python", autonomy.get("initial_python"))
                    execution_root = c.environments.source(image)
                    failed_imports.clear()
                    probes.clear()
                    explored_paths.clear()
                    if image not in tried_images:
                        tried_images.add(image)
                        progress = Progress()
                        warned = False
                    else:
                        progress.request_action = True
                        t["diagnostics"].append(dict(turn=len(t["turns"]) - 1,
                            intervention="act", reason="环境与先前相同，保留已有调用与纠错进度"))

                data["environment_result"] = entry
                data["instruction"] = (
                    "原目标不变。环境已就绪，可调用真实入口。"
                    if entry.get("image")
                    else "环境未改变。根据构建错误选择其他组合，无法恢复时保留计划和具体错误。"
                )
                continue
            if v6 and act == "plan" and failed_imports:
                repeated = failed_imports.keys() & goals.import_bindings(
                    got.get("explore", got.get("program", ""))
                )
                if repeated:
                    error_key = ("repeated_import", tuple(sorted(repeated)))
                    if error_key in seen:
                        t["gap"] = (
                            "导入前置条件仍不成立，计划未切换到可用路径。"
                            + "、".join(f"{m}.{n}" for m, n in sorted(repeated))
                        )
                        return
                    seen.add(error_key)
                    data = {
                        **payload(page, t),
                        "instruction": "该导入已在本次独立探测中失败。请改用有示例的其他导入路径，不能仅修改后续代码。没有可核对入口时说明缺口。",
                    }
                    continue
            if (
                v6
                and (act == "plan" or autonomy and act == "repair")
                and "explore" in got
            ):
                code = got["explore"]
                if (
                    supervised
                    and progress.request_action
                    and any(
                        goals.call_route(p["program"]) == goals.call_route(code)
                        for p in t.get("probes", [])
                    )
                ):
                    stop_cycle("相同调用的探索未产生新观测，缺少可独立执行的方案")
                    return
                observation = await probe_program(code, "explore")
                data = {
                    **(data if act == "repair" else payload(page, t)),
                    "explored": code,
                    "instruction": "根据试调返回的结构和实际异常决定下一步。若入口已成立请调用 execute 提交完整用例，保留目标和原始反例。",
                    "detail": tools.clean(str(observation.get("detail", "")))[:600],
                    "shape": goals.shape(observation.get("value")),
                    "error": observation.get("error", ""),
                    "usage_shape": observation.get("usage_shape"),
                }
                continue
            if act == "review":
                require(
                    got.get("action") in ("repair", "accept", "review")
                    and type(got.get("reason")) is str
                    and got["reason"].strip(),
                    "无效复核",
                )
                require(type(got.get("next", "")) is str, "后续目标格式无效")
                if (
                    got["action"] == "repair"
                    and t["attempts"][-1]["verdict"] == "blocked"
                ):
                    last = t["attempts"][-1]
                    if (
                        last["spec"].get("protocol") in (4, 5, 6)
                        and "value" in last["observed"]
                        and not last["observed"].get("error")
                    ):
                        t.update(
                            review=got,
                            gap="已有真实返回，比较规则或读数选择不成立。保留本次证据，不能事后更换字段或预期。",
                        )
                        return
                    prior = last["spec"]
                    act = "repair"
                    data = {
                        key: value for key, value in data.items() if key != "unverified"
                    }
                    await look_up(
                        " ".join([got["reason"], prior["program"], *data["errors"]])
                    )
                    if autonomy:
                        await recover_usage(prior["program"])
                        progress = Progress()
                        from . import harness_setup

                        choices = harness_setup.initialization_choices(
                            prior["program"], last["observed"], page["usage"]+sorted(examples), page["packages"]
                        )
                        if choices:
                            data["documented_initialization"] = choices
                            data["setup_note"] = (
                                "本次缺少运行环境初始化。示例已证明以下操作与实例对应。"
                                "仅选适用的一项，在 after 指定的原程序行后立即插入 statement。"
                                "全部导入、输入、原调用顺序及输出保持不变，复跑后再按下一条观测纠正。"
                            )
                        if last["observed"].get("error") == "TypeError":
                            data["read_note"] = (
                                "如果取得记录的方法明确多传了一个字段名且尚未进入该方法，"
                                "可将末尾字段名移到同一次返回值上取下标，保留对象、键、写入值和预期。"
                                "仅限紧接着按相同键写入后的读取，其余调用保持不变。"
                            )
                    data.update(
                        reason=got["reason"],
                        usage=page["usage"] + sorted(examples),
                        usage_policy=retrieval.USAGE_ONLY,
                    )
                    continue
                if (
                    got["action"] == "accept"
                    and c.job.state["journeys"]["version"] >= 2
                    and t["attempts"][-1]["verdict"] != "blocked"
                ):
                    missing = proof.support_gap(
                        t["attempts"][-1],
                        got,
                        strict=c.job.state["journeys"]["version"] >= 3,
                    )
                    if v6 and not missing and not isinstance(got.get("coverage"), dict):
                        missing = (
                            "补充 coverage，逐项核对目标覆盖情况。证据不足时用 review。"
                        )
                    if missing:
                        signature = ("review", failure_key(missing))
                        t["diagnostics"].append(
                            dict(turn=len(t["turns"]) - 1, reason=missing)
                        )
                        # A withdrawn interpretation is a substantive conflict.
                        # Never ask the model to rephrase it into approval.
                        if proof.withdrawn_basis(t["attempts"][-1], got):
                            t.update(review=got, gap=missing)
                            return
                        if signature not in seen:
                            seen.add(signature)
                            data = {
                                **data,
                                "error": missing,
                                "correction": "只修正复核说明。依据不支持判断时使用 review，不能更改期望。",
                            }
                            continue
                        t["gap"] = missing
                t["review"] = got
                if got.get("next") and c.job.state["journeys"]["version"] < 3:
                    n = got.get("next_line")
                    if (
                        type(n) is int
                        and n in range(1, len(page["sources"]) + 1)
                        and n not in used
                    ):
                        used.add(n)
                        return work(page, got["next"], n)
                    t["deferred"] = "后续目标没有指向新的原文依据"
                return
            if got.get("gap") and type(got["gap"]) is str:
                # A missing usage example may be solvable from another part of the
                # frozen repository. A second identical gap signals no progress.
                if (
                    act == "plan"
                    and not examples
                    and not found_routes
                    and not (scoped and not data.get("eligible_source_numbers"))
                ):
                    matched = await look_up(got["gap"])
                    routes = await find_route(got["gap"])
                    if matched or routes:
                        data = {
                            **payload(page, t),
                            "previous_gap": got["gap"],
                            "public_routes_for_usage_only": routes,
                            "usage_policy": retrieval.USAGE_ONLY,
                            "related_usage": matched,
                            "instruction": "先检查补读材料能否解除前置障碍。仍缺业务依据则保留缺口。可以用 read 继续检索。",
                        }
                        continue
                t["gap"] = got["gap"]
                return
            if (act == "plan" or autonomy and act == "repair") and type(
                got.get("read")
            ) is str:
                if v6:
                    terms = retrieval_intent(got["read"])
                    if (
                        supervised
                        and progress.request_action
                        and (not autonomy or not terms or terms in searches)
                    ):
                        stop_cycle("已提示切换到实际调用，仍在重复检索，目标未验证")
                        return
                    if supervised and (not terms or terms in searches):
                        progress.request_action = True
                        t["diagnostics"].append(
                            dict(
                                turn=len(t["turns"]) - 1,
                                intervention="act",
                                reason="重复检索",
                            )
                        )
                        continue
                    require(
                        terms and terms not in searches,
                        "重复检索没有提供新的问题。使用已给出的公开入口做 explore 或正式操作，有特定缺失符号时查该符号，仍缺条件时保留 gap。",
                    )
                    searches.add(terms)
                excerpts = await c.job.thread(candidates, c, got["read"], retrieved)
                diagnostic = dict(
                    turn=len(t["turns"]) - 1, query=got["read"], matches=excerpts
                )
                t["diagnostics"].append(diagnostic)
                additions = []
                if scoped and act == "plan" and not t["attempts"]:
                    packets = c.job.state["journeys"]["packets"]
                    refs = await asyncio.to_thread(
                        proof.reference_search, page, packets, got["read"]
                    )
                    if refs:
                        diagnostic["extra_sources"] = refs
                        before = len(page["sources"])
                        page = proof.extend_references(
                            page, {p["id"]: p for p in packets}, refs
                        )
                        additions = [r["quote"] for r in page["sources"][before:]]
                related = await look_up(got["read"])
                routes = await find_route(got["read"])
                if act == "repair":
                    data.update(
                        supplement=excerpts,
                        related_usage=related,
                        public_routes_for_usage_only=routes,
                    )
                    if progress.read(
                        got["read"], [e[2] for e in excerpts] + related + routes
                    ) == "act" or not (routes or related or excerpts):
                        progress.request_action = True
                    data["instruction"] = (
                        "依据补充材料试调或提交修正。当前检查条件保持不变。"
                    )
                    continue
                if supervised:
                    lines = [e[2] for e in excerpts] + related + routes + additions
                    if progress.read(got["read"], lines) == "act" or not lines:
                        progress.request_action = True
                        t["diagnostics"].append(
                            dict(
                                turn=len(t["turns"]) - 1,
                                intervention="act",
                                reason="未找到新的调用入口",
                            )
                        )
                        # Keep the earlier usable context and failure instead of
                        # replacing them with unrelated, newly retrieved text.
                        if not routes and not related and not additions:
                            continue
                    if data.get("public_routes_for_usage_only"):
                        routes = list(
                            dict.fromkeys(data["public_routes_for_usage_only"] + routes)
                        )
                require(
                    excerpts or related or routes or additions,
                    "检索无新材料，直接设计或说明缺口",
                )
                data = {
                    **payload(page, t),
                    **(
                        {
                            "instruction": "本次已检索 "
                            + got["read"]
                            + "。优先用已找到的入口探索或设计。仅在缺具体新符号时换词检索。",
                            "prior_searches": [
                                sorted(x) for x in sorted(searches, key=sorted)
                            ],
                        }
                        if v6
                        else {}
                    ),
                    "supplement": excerpts,
                    "public_routes_for_usage_only": routes,
                    "related_usage": related,
                    "usage_policy": retrieval.USAGE_ONLY,
                }
                continue
            if v6 and act == "plan":
                require(
                    aim is not None,
                    "先给出 aim，包含 when、then、risk 和 wrong 四个字段。wrong 必须使用实际输出键和故意错误的 JSON 值",
                )
            if autonomy and act == "plan" and initial and t.get("probes") and not aim:
                require(
                    "program" in got and goals.valid(got.get("aim")),
                    "正式执行须独立声明完整业务目标",
                )
            if autonomy and "program" in got:
                got = dict(got, program=normalize.result_expression(got["program"]))
            spec = design(
                got,
                page,
                prior,
                observation=t["attempts"][-1]["observed"] if prior else None,
                objective=goals.frozen_objective(t, page, proof.decode)
                if prior and nullable == "lookup"
                else None,
                additional_usage=sorted(examples),
                version=c.job.state["journeys"]["version"],
            )
            positions = {q["line"] for q in spec["checks"]}
            required = initial["line"] if initial else t.get("target")
            require(
                not required or required in positions,
                f"目标必须有一条 checks 的 line 等于 required_source={required}。依据不足请返回 gap，不能转而测试其他功能",
            )
            if autonomy and act=="plan" and image and page.get("scope_version")==1:
                if page.get("output_basis_version") == 1:
                    basis_errors = harness_scope.status_objections(spec)
                    require(not basis_errors," ".join(basis_errors))
                setup_only = harness_scope.setup_only_results(spec)
                require(
                    not setup_only,
                    "仅构造了 " + ", ".join(setup_only)
                    + " 并读取初始化字段。需要让实际调用者触发操作，再读取同一对象产生的响应。"
                    "当前方案只能试调，保持原文、输入条件和全部判据不变。",
                )
            unique = digest(
                [spec["program"], spec["checks"], image]
                if autonomy
                else [spec["program"], spec["checks"]]
            )
            require(unique not in seen_cases, "未获得新的可执行方案")
            seen_cases.add(unique)
        except (
            ValueError,
            KeyError,
            AttributeError,
            TypeError,
            IndexError,
            SyntaxError,
            RuntimeError,
            OverflowError,
            RecursionError,
        ) as e:
            reason = tools.clean(str(e))[:500] or type(e).__name__
            if (
                autonomy
                and act == "plan"
                and isinstance(got, dict)
                and "line 必须从原文索引中选择" in reason
            ):
                reason = agent.line_feedback(page, got, reason)
            t["diagnostics"].append(dict(turn=len(t["turns"]) - 1, reason=reason))
            signature = act, failure_key(reason)
            if (
                autonomy
                and act == "plan"
                and isinstance(got, dict)
                and "拒绝条件" in reason
                and (exception := agent.unsupported_exception(got))
            ):
                key = ("inadmissible_exception", exception)
                if key in seen:
                    stop_cycle(
                        "平台尚不能将该异常与执行故障独立区分，已保留原目标及现有记录。"
                        + exception
                    )
                    return
                seen.add(key)
            if (
                autonomy
                and act in ("plan", "repair")
                and isinstance(got, dict)
                and agent.correction_key(got)
            ):
                # Inference time may trigger a focused final attempt only when
                # we have already supplied this feedback and there is no new signal.
                if progress.new_blocker((act, failure_key(reason))) and not progress.no_observation():
                    warned = False
                elif progress.inference >= 180:
                    progress.request_action = True
            if (
                autonomy
                and act == "repair"
                and isinstance(got, dict)
                and isinstance(got.get("program"), str)
            ):
                await recover_usage(got["program"])
                signature += (digest(got["program"]),)
                if progress.rejected(
                    failure_key(reason),
                    (agent.correction_key(got), len(examples), len(probes)),
                ):
                    stop_cycle("重复修正未产生新的操作或证据。" + reason)
                    return
                if (
                    not progress.request_action
                    and agent.correction_key(got) not in explored_paths
                ):
                    try:
                        explored_paths.add(agent.correction_key(got))
                        trial = await probe_program(got["program"], "program")
                        data["diagnostic_probe"] = dict(
                            shape=goals.shape(trial.get("value")),
                            error=trial.get("error"),
                            detail=tools.clean(str(trial.get("detail", "")))[:600],
                        )
                    except (ValueError, TypeError, SyntaxError, RuntimeError) as exc:
                        data["trial_error"] = tools.clean(str(exc))[:240]
            if (
                autonomy
                and act == "plan"
                and isinstance(got, dict)
                and "explore" in got
            ):
                data["failed_probe"] = got.get("explore")
            if v6 and act == "plan":
                # A different program can be progress even if it hits the same diagnostic.
                signature += (digest(row.get("answer", "")),)
                family = ("family", failure_key(reason))
                route = ()
                if isinstance(got, dict) and type(got.get("program")) is str:
                    route = goals.call_route(got["program"])
                elif (
                    autonomy
                    and isinstance(got, dict)
                    and type(got.get("explore")) is str
                ):
                    route = goals.call_route(got["explore"])
                if supervised and progress.rejected(
                    family,
                    (agent.correction_key(got) or route, len(examples), len(probes))
                    if autonomy
                    else route,
                ):
                    stop_cycle("相同调用再次被退回，缺少新的执行依据。" + reason)
                    return
                basis = (family, route, len(retrieved), len(examples))
                if not supervised and basis in seen:
                    t["gap"] = reason
                    return
                seen.add(basis)
                if (
                    getattr(c, "root", None)
                    and isinstance(got, dict)
                    and type(got.get("program")) is str
                ):
                    if (
                        aim
                        and (agent.correction_key(got) if autonomy else route)
                        not in explored_paths
                        and not t.get("attempts")
                        and not got.get("explore")
                    ):
                        # Only replay the unchanged candidate in an isolated guest.
                        # A failed proof must never become a formal test this way.
                        try:
                            explored_paths.add(
                                agent.correction_key(got) if autonomy else route
                            )
                            observed = await probe_program(got["program"], "program")
                        except (
                            ValueError,
                            TypeError,
                            KeyError,
                            SyntaxError,
                            RecursionError,
                            OverflowError,
                            RuntimeError,
                        ):
                            pass
                        else:
                            data["diagnostic_probe"] = dict(
                                shape=goals.shape(observed.get("value")),
                                error=observed.get("error", ""),
                                detail=tools.clean(str(observed.get("detail", "")))[
                                    :600
                                ],
                                calls=[
                                    v["function"]
                                    for v in observed.get("calls", [])
                                    if v.get("function")
                                ],
                                instruction="仅据此修复调用路径。探测未作验收，正式用例仍须重新执行并验证原有目标和反例。",
                            )
                    try:
                        additional = await c.job.thread(
                            hints, c.root, got["program"], page["packages"]
                        )
                    except (
                        ValueError,
                        RecursionError,
                        SyntaxError,
                        TypeError,
                        KeyError,
                    ):
                        additional = ""
                    if additional:
                        data["preflight_signatures"] = additional
            if signature in seen or act == "review":
                t["gap"] = reason
                return
            seen.add(signature)
            if (
                act == "plan"
                and not examples
                and not retrieved
                and len(c.job.state["journeys"]["packets"]) > 1
            ):
                # Let the model use sibling call patterns after a rejected
                # plan too. A new prompt must carry the previous failure.
                matched = await look_up(reason + " " + row["answer"])
                if matched:
                    data.update(
                        related_usage=matched, usage_policy=retrieval.USAGE_ONLY
                    )
            if (
                autonomy
                and act == "plan"
                and isinstance(got, dict)
                and isinstance(got.get("program"), str)
            ):
                await recover_usage(got["program"])
                if examples:
                    data["related_usage"] = sorted(examples)
            data = {
                **(payload(page, t) if act == "plan" else data),
                **{
                    k: data[k]
                    for k in (
                        "related_usage",
                        "usage_policy",
                        "supplement",
                        "prior_searches",
                        "public_routes_for_usage_only",
                        "failed_probe",
                        "preflight_signatures",
                        "diagnostic_probe",
                    )
                    if k in data
                },
                "error": reason,
                **(
                    {"next_attempt": agent.retry_advice(got, reason, page)}
                    if autonomy and isinstance(got, dict)
                    else {}
                ),
                "correction": (
                    "仅修正执行方法，不改变输入、操作和预期。可查文档、试调、补充依赖或报告缺口。"
                    if act == "repair"
                    else "前次方案被退回，尚未执行。逐项排除 error 所述问题，不能重复原方案。保留原业务目标和输入条件。若本条件无法核对则明确返回 gap。"
                ),
                "previous": row["answer"],
                "instruction": (
                    "仅更正校验失败的位置。"
                    if act == "repair"
                    else "已提供的 document_inputs 可以直接传入。只断言原文承诺的结果，依据不足的额外检查删去。"
                    + (
                        "其他可验证的业务请列到 also，保留各自的 line。"
                        if not t.get("target")
                        else ""
                    )
                ),
            }
            if data.get("next_attempt", {}).get("preflight") or data.get(
                "next_attempt", {}
            ).get("unsupported_exception"):
                pending_feedback = dict(
                    action=act,
                    turn=len(t["turns"]) - 1,
                    checks=got["checks"],
                    feedback=data["next_attempt"].get(
                        "preflight", data["next_attempt"]
                    ),
                )
            elif isinstance(got, dict) and "program" in got:
                pending_feedback = {}
            continue
        planned_at = len(t["turns"]) - 1
        if (
            v6
            and act == "plan"
            and not t["attempts"]
            and not goals.controls(aim, spec, nullable=nullable)
            and image
            and goals.independent_control_input(t, aim, spec, proof.decode)
        ):
            # Keep the exact original program even when the model proposes
            # another comparison. This call cannot suppress the planned run.
            await planner.invoke(
                model, config, t, "plan", goals.control_request(aim, spec)
            )
        used.update(positions)
        if not image:
            t.update(proposed=spec, gap="运行环境未就绪，保留未执行计划")
            return
        prev = row["parent"]
        a = dict(
            spec=spec,
            id=digest([t["id"], spec, prev]),
            turn=planned_at,
            previous=prev,
            task=t["id"],
            snapshot=policy["snapshot"],
            image=image,
            frozen=now(),
        )
        t.update(status="running", dispatch=a)
        c.progress()
        a["started"] = now()
        try:
            obs = await c.job.thread(
                tools.observe,
                execution_root,
                image,
                spec["program"],
                execution_mode(t["attempts"]),
                *([spec["inputs"]] if spec.get("inputs") else []),
            )
        except Exception as e:
            obs = dict(error=type(e).__name__, detail=tools.clean(str(e))[:500])
        a.update(observed=obs, **proof.assess(spec, obs, page), finished=now())
        a["receipt"] = digest(a)
        del t["dispatch"]
        t["attempts"].append(a)
        act = "review"
        data = review_body(page, a, used)
        if v6:
            update = goals.control_change(
                t, {"aim": aim}, proof.decode, nullable=nullable
            )
            if update:
                data["counterexample_correction"] = update
                data["instruction_for_review"] = (
                    "正式执行前已更正错误读数。请核对 counterexample_correction 是否仍对应原 risk，"
                    "若偏离必须标记 coverage.complete=false。"
                )
        if a["verdict"] == "blocked" and getattr(c, "root", None):
            data["signatures_for_usage_only"] = await c.job.thread(
                hints, c.root, spec["program"], page["packages"]
            )


async def run(c, policy):
    j = c.job.state["journeys"]
    autonomous = bool(policy.get("journeys", {}).get("agent"))
    if autonomous:
        c.environments = agent.Environments(c)
    pages = {p["id"]: p for p in j["packets"]}
    supervised = policy.get("journeys", {}).get("supervision_version") == 1
    nullable = (
        "lookup"
        if policy.get("journeys", {}).get("agent", {}).get("version") in (2, 3)
        else supervised
    )
    # One ready entry per packet. Its siblings serialize access to the same
    # sources. Requeue behind unrelated packets after each finished goal.
    pending = deque((deque([t]), set(), set()) for t in j["tasks"])
    issued = set()
    window = []
    pause = None

    async def worker():
        nonlocal pause
        model = planner.make_model(c.config)
        while pending and pause is None:
            children, used, seen = pending.popleft()
            t = children.popleft()
            while t:
                try:
                    nxt = await handle(
                        c, model, t, pages[t["packet"]], policy, used, seen
                    )
                except Exception as e:
                    if "dispatch" in t:
                        raise
                    t["gap"] = type(e).__name__ + " " + tools.clean(str(e))[:400]
                    nxt = None
                material = proof.reference_view(
                    t,
                    pages[t["packet"]],
                    pages,
                    policy.get("journeys", {}).get("agent"),
                )
                if policy.get("journeys", {}).get("alignment_version") == 1:
                    before = proof.business_record(t, material, nullable=nullable)
                    if proof.needs_alignment(t, before):
                        # Fresh conversation, no prior model verdict or reasoning.
                        # Never allow an appeal to replace a rejected observation.
                        t["status"] = "review"
                        if not supervised:
                            c.progress()
                        independent = dict(
                            turns=[], packet=t["packet"], attempts=t["attempts"]
                        )
                        t["alignment"] = await planner.invoke(
                            model,
                            request_config(c, t) if supervised else c.config,
                            independent,
                            "review",
                            goals.alignment_input(before, t["attempts"][-1]),
                        )
                        extra = goals.clarification(
                            before, t["attempts"][-1], t["alignment"], proof.decode
                        )
                        if extra:
                            t["alignment_addendum"] = await planner.invoke(
                                model,
                                request_config(
                                    c, t, alignment_slot="alignment_addendum"
                                )
                                if supervised
                                else c.config,
                                dict(
                                    turns=[], packet=t["packet"], attempts=t["attempts"]
                                ),
                                "review",
                                extra,
                            )
                finish(t, j["version"], material, nullable=nullable)
                if j["version"] >= 3:
                    page = pages[t["packet"]]
                    for spec in proof.related_goals(
                        t, page, used, issued, version=j["version"]
                    ):
                        child = work(page, spec["focus"], spec["target"])
                        child.update(parent=spec["parent"], from_turn=spec["from_turn"])
                        children.append(child)
                        j["tasks"].append(child)
                    if supervised and children:
                        pending.append((children, used, seen))
                        nxt = None
                    else:
                        nxt = children.popleft() if children else None
                elif nxt:
                    if any(old["id"] == nxt["id"] for old in j["tasks"]):
                        nxt = None
                    else:
                        j["tasks"].append(nxt)
                if supervised and pause is None:
                    if t["verdict"] in ("pass", "fail"):
                        window.clear()
                    else:
                        window.append(t)
                        if pending:
                            pause = proof.stagnation(window)
                            if pause and autonomous:
                                # Defer this stalled cohort, not unrelated work.
                                j.setdefault("interventions", []).append(pause)
                                window.clear()
                                pause = None
                                if pending:
                                    pending.rotate(1)
                            if pause:
                                j["pause"] = pause
                j["summary"] = proof.summarize(j["tasks"])
                c.progress()
                t = nxt

    async with asyncio.TaskGroup() as group:
        for _ in range(2):
            group.create_task(worker())
    j["links"] = proof.projection(j["tasks"], c.job.scope.report["obligations"])[
        "links"
    ]
    if any(p.get("scope_version")==1 for p in j["packets"]):
        j["source_register"]=proof.source_register(j)
        if j["source_register"]["counts"].get("unassigned"):
            c.job.gap("journeys","存在尚未登记用途的材料，保留待核",kind="coverage")
    if pause:
        c.job.gap(
            "journeys",
            f"已暂停业务规划。{pause['seconds']} 秒内 {pause['requests']} 次请求均未形成可核验的业务结论，"
            f"其中 {pause['reads']} 次检索，{pause['rejected']} 次方案退回。"
            f"保留 {j['summary']['pending']} 个未启动目标，其他检查继续执行。",
            kind="execution",
        )
    elif any(t["verdict"] != "pass" for t in j["tasks"]):
        c.job.gap(
            "journeys",
            "业务分项存在差异、待复核或未完成项，详见独立用例记录",
            kind="coverage",
        )
    c.progress()


async def execute(c, policy):
    jobs = iter(policy["cases"])

    async def replay():
        for spec in jobs:
            await c.trial(spec, "planned")

    async with asyncio.TaskGroup() as group:
        group.create_task(run(c, policy))
        # The model and native suite also run guests. Ease pressure on the daemon
        # when even a fresh container takes several seconds to start.
        for _ in range(2):
            group.create_task(replay())
