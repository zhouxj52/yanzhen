"""Extract public, literal I/O examples. No imports or evaluation of project code here."""

from __future__ import annotations
import ast
import json
import math
import shlex
from itertools import chain
from pathlib import Path
import re
from ..verifyagent.security import Redactor

NAME = r"[a-zA-Z]\w*"


def value(node, variables):
    if isinstance(node, ast.Name) and node.id in variables:
        return variables[node.id][0]
    if isinstance(node, ast.Tuple) and not variables:
        return {"$tuple": [value(i, {}) for i in node.elts]}
    if isinstance(node, ast.List):
        return [value(i, variables) for i in node.elts]
    if isinstance(node, ast.Dict) and all(
        isinstance(k, ast.Constant) and isinstance(k.value, str) and k.value != "$tuple"
        for k in node.keys
    ):
        return {k.value: value(v, variables) for k, v in zip(node.keys, node.values)}
    result = ast.literal_eval(node)
    if (
        isinstance(result, (str, int, bool))
        or (isinstance(result, float) and math.isfinite(result))
        or result is None
    ):
        return result
    raise ValueError("非 JSON 字面量")


def py_examples(root, lines):
    imports, variables = {}, {}
    state = {}
    for i, line in enumerate(lines):
        if line.strip().startswith(("```", "~~~")):
            state.clear()
            variables.clear()
        m = re.match(r"^(\s*)>>> (.+)$", line)
        if not m:
            continue
        try:
            tree = ast.parse(m[2]).body
            if len(tree) != 1:
                continue
            entry = tree[0]
            expr = getattr(entry, "value", None)
            # Recognize paired, scoped state setters only. Never evaluate a line of
            # documentation as code. An unsupported setter invalidates the context.
            if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute):
                parts = ast.unparse(expr.func).split(".")
                if parts[0] in imports and parts[-1] in (
                    "activate",
                    "deactivate",
                    "set_locale",
                    "set_language",
                    "configure",
                    "set_options",
                    "set_context",
                    "reset",
                ):
                    package = imports[parts[0]][0]
                    key = (package, *parts[1:-1])
                    if (
                        parts[-1] in ("deactivate", "reset")
                        and not expr.args
                        and not expr.keywords
                    ):
                        state.pop(key, None)
                    else:
                        state[key] = None
                        if (
                            len(parts) <= 3
                            and all(re.fullmatch(NAME, x) for x in parts)
                            and parts[-1] in ("activate", "set_locale", "set_language")
                            and len(expr.args) == 1
                            and not expr.keywords
                            and isinstance(expr.args[0], ast.Constant)
                            and isinstance(expr.args[0].value, str)
                            and re.fullmatch(
                                r"[a-zA-Z]{2,3}(?:[-_][a-zA-Z0-9]{2,8})*",
                                expr.args[0].value,
                            )
                        ):
                            state[key] = (
                                i,
                                dict(path=parts[1:], argument=expr.args[0].value),
                            )
                    if isinstance(entry, ast.Assign):
                        for t in entry.targets:
                            if isinstance(t, ast.Name):
                                imports.pop(t.id, None)
                                variables.pop(t.id, None)
                    continue
            if isinstance(entry, (ast.Import, ast.ImportFrom)):
                for item in entry.names:
                    name = item.asname or item.name
                    long = (
                        entry.module + "."
                        if isinstance(entry, ast.ImportFrom) and entry.module
                        else ""
                    ) + item.name
                    if isinstance(entry, ast.ImportFrom) and entry.level:
                        continue
                    variables.pop(name, None)
                    imports[name] = (long, i)
                continue
            if (
                isinstance(entry, ast.Assign)
                and len(entry.targets) == 1
                and isinstance(entry.targets[0], ast.Name)
            ):
                key = entry.targets[0].id
                imports.pop(key, None)
                variables.pop(key, None)
                variables[key] = (value(entry.value, {}), i)
                continue
            if (
                not isinstance(entry, ast.Expr)
                or not isinstance(entry.value, ast.Call)
                or i + 1 == len(lines)
            ):
                continue
            call = entry.value
            display = False
            materialize = False
            if (
                isinstance(call.func, ast.Name)
                and call.func.id == "print"
                and len(call.args) == 1
                and not call.keywords
                and isinstance(call.args[0], ast.Call)
            ):
                call = call.args[0]
                display = True
            if (
                isinstance(call.func, ast.Name)
                and call.func.id == "list"
                and len(call.args) == 1
                and not call.keywords
                and isinstance(call.args[0], ast.Call)
            ):
                call = call.args[0]
                materialize = True
            if isinstance(call.func, ast.Attribute) and isinstance(
                call.func.value, ast.Name
            ):
                module, imp = imports[call.func.value.id]
                func = call.func.attr
            elif isinstance(call.func, ast.Name):
                full, imp = imports[call.func.id]
                module, func = full.rsplit(".", 1)
            else:
                continue
            if not all(re.fullmatch(NAME, x) for x in [*module.split("."), func]):
                continue
            local = Path(*module.split("."))
            if not any(
                (folder / local / "__init__.py").is_file()
                or (folder / local.with_suffix(".py")).is_file()
                for folder in (root, root / "src")
            ):
                continue
            if any(not k.arg or not re.fullmatch(NAME, k.arg) for k in call.keywords):
                continue
            args = [value(a, variables) for a in call.args]
            kwargs = {kw.arg: value(kw.value, variables) for kw in call.keywords}
            used = [
                variables[n.id][1]
                for n in ast.walk(call)
                if isinstance(n, ast.Name) and n.id in variables
            ]
            if any(imp > n for n in used):
                continue
            setters = [v for k, v in state.items() if k[0] == module]
            if None in setters:
                continue
            used.extend(n for n, _ in setters)
            end = i + 1
            if display:
                while (
                    end + 1 < len(lines)
                    and lines[end + 1].strip()
                    and lines[end + 1].startswith(m[1])
                    and not lines[end + 1].strip().startswith(">>>")
                ):
                    end += 1
                expected = "\n".join(x[len(m[1]) :] for x in lines[i + 1 : end + 1])
                if not expected or "..." in expected or "Traceback" in expected:
                    continue
            else:
                expected = value(ast.parse(lines[i + 1].strip(), mode="eval").body, {})
            yield (
                imp,
                min([i, *used]),
                end,
                dict(
                    module=module,
                    method=func,
                    args=args,
                    kwargs=kwargs,
                    materialize=materialize,
                    **({"setup": [v for _, v in sorted(setters)]} if setters else {}),
                ),
                expected,
            )
        except (SyntaxError, ValueError, TypeError, KeyError, RecursionError):
            continue


def js_examples(package, lines):
    aliases = {}
    for i, line in enumerate(lines):
        if m := re.fullmatch(
            r"\s*(?:const|var|let)\s+("
            + NAME
            + r")\s*=\s*require\(['\"]([^'\"]+)['\"]\);?\s*",
            line,
        ):
            aliases.pop(m[1], None)
            if m[2] == package:
                aliases[m[1]] = i
        if m := re.fullmatch(
            r"\s*import (" + NAME + r") from ['\"]([^'\"]+)['\"];?\s*", line
        ):
            aliases.pop(m[1], None)
            if m[2] == package:
                aliases[m[1]] = i
        if (
            "//" not in line
            and i + 1 < len(lines)
            and re.fullmatch(r"\s*//\s*(?:=>|→|➜)\s*.+", lines[i + 1])
        ):
            line += " " + lines[i + 1]
            end = i + 1
        else:
            end = i
        m = re.fullmatch(
            r"\s*("
            + NAME
            + r")(?:\.("
            + NAME
            + r"))?\((.*)\);?\s*//\s*(?:=>|→|➜|returns?\s+)?\s*(.+)",
            line,
        )
        if not m or m[1] not in aliases or m[2] in ("constructor", "prototype"):
            continue
        try:
            literals = {
                k: (v, 0)
                for k, v in {"true": True, "false": False, "null": None}.items()
            }
            args = value(ast.parse("[" + m[3] + "]", mode="eval").body, literals)
            result = value(ast.parse(m[4].strip(), mode="eval").body, literals)
            yield (
                aliases[m[1]],
                i,
                end,
                dict(
                    module=package,
                    method=m[2] or "default",
                    args=args,
                    **({"callable": True} if not m[2] else {}),
                ),
                result,
            )
        except (SyntaxError, ValueError, RecursionError, TypeError):
            continue


def cli_examples(root, lines):
    """An adjacent Markdown Python example and literal console transcript.

    The script runs only inside the unprivileged isolated library worker.
    Never send the script to a shell or infer expectations from its body.
    """
    for start, line in enumerate(lines):
        if line.strip() not in ("\x60\x60\x60python", "\x60\x60\x60py"):
            continue
        try:
            end = lines.index("\x60\x60\x60", start + 1)
            j = end + 1
            while not lines[j].strip():
                j += 1
            if lines[j].strip() not in (
                "\x60\x60\x60",
                "\x60\x60\x60console",
                "\x60\x60\x60shell",
                "\x60\x60\x60bash",
            ):
                continue
            match = re.fullmatch(
                r"\$ python3? ([a-zA-Z][\w-]*\.py)( .*)?", lines[j + 1]
            )
            if not match:
                continue
            argv = shlex.split(match[2] or "")
            if not all(
                re.fullmatch(r"[\w=.-]+", arg) and ".." not in arg for arg in argv
            ):
                continue
            stop = lines.index("\x60\x60\x60", j + 2)
            output = lines[j + 2 : stop]
            if not output or any(t.startswith(("$", "...", "#")) for t in output):
                continue
            script = "\n".join(lines[start + 1 : end])
            if len(script) > 1800:
                continue
            tree = ast.parse(script)
            if not isinstance(tree.body[0], ast.Import) or len(tree.body[0].names) != 1:
                continue
            module = tree.body[0].names[0].name
            if not re.fullmatch(NAME, module) or not any(
                (base / module / "__init__.py").is_file()
                for base in (root, root / "src")
            ):
                continue
            if not all(isinstance(n, (ast.FunctionDef, ast.If)) for n in tree.body[1:]):
                continue
            if (
                not isinstance(tree.body[-1], ast.If)
                or ast.unparse(tree.body[-1].test) != "__name__ == '__main__'"
            ):
                continue
            if not all(
                isinstance(
                    n,
                    (
                        ast.Module,
                        ast.Import,
                        ast.alias,
                        ast.FunctionDef,
                        ast.If,
                        ast.arguments,
                        ast.arg,
                        ast.Constant,
                        ast.Compare,
                        ast.Eq,
                        ast.Call,
                        ast.Name,
                        ast.Expr,
                        ast.keyword,
                        ast.For,
                        ast.Load,
                        ast.Store,
                        ast.JoinedStr,
                        ast.FormattedValue,
                        ast.Attribute,
                    ),
                )
                for n in ast.walk(tree)
            ):
                continue
            functions = {n.name for n in tree.body if isinstance(n, ast.FunctionDef)}
            if any(
                not isinstance(n.value, ast.Name)
                or n.value.id != module
                or not re.fullmatch(NAME, n.attr)
                for n in ast.walk(tree)
                if isinstance(n, ast.Attribute)
            ):
                continue
            if any(
                not isinstance(n.func, ast.Attribute)
                and not (
                    isinstance(n.func, ast.Name)
                    and n.func.id in functions | {"print", "range"}
                )
                for n in ast.walk(tree)
                if isinstance(n, ast.Call)
            ):
                continue
            stdin = ""
            # Only prompts declared in the same public example may consume user input.
            prompts = [
                k.value.value
                for k in ast.walk(tree)
                if isinstance(k, ast.keyword)
                and k.arg == "prompt"
                and isinstance(k.value, ast.Constant)
                and isinstance(k.value.value, str)
            ]
            if prompts:
                if len(prompts) != 1 or not output[0].startswith(prompts[0] + ": "):
                    continue
                stdin = output[0][len(prompts[0]) + 2 :] + "\n"
                # With a pipe the prompt is written to stdout but stdin is not echoed.
                # Preserve the prompt as part of the expected transcript.
                if len(output) < 2:
                    continue
                output = [prompts[0] + ": " + output[1], *output[2:]]
            if not output or not any(x.strip() for x in output):
                continue
            yield (
                start + 1,
                start,
                stop,
                dict(
                    module=module,
                    method=match[1],
                    script=script,
                    args=argv,
                    stdin=stdin,
                ),
                "\n".join(output),
            )
        except (SyntaxError, IndexError, ValueError, RecursionError):
            continue


def examples(root, stack):
    from .discovery import documents, SECRET

    package = (
        json.loads((root / "package.json").read_bytes())["name"]
        if stack == "js"
        else None
    )
    rows = []
    seen = set()
    for file, text in documents(root).items():
        if re.search(r"(?i)(versions|changelog|history|migration|release[s]?)\.", file):
            continue
        lines = text.splitlines()
        iterator = (
            js_examples(package, lines)
            if stack == "js"
            else chain(py_examples(root, lines), cli_examples(root, lines))
        )
        for imp, start, end, call, result in iterator:
            quote = "\n".join(lines[start : end + 1])
            label = call["module"] + "." + call["method"]
            key = json.dumps(call, sort_keys=True)
            identity = (key, type(result), repr(result))
            if identity in seen or not re.fullmatch(r"[\w@./-]+", label):
                continue
            if (
                len(quote) > 700
                or SECRET.search(lines[imp] + quote)
                or Redactor()([call, result]) != [call, result]
            ):
                continue
            if result is None or isinstance(result, (dict, list)):
                # Compare canonical JSON to preserve null, order, length and element types.
                call["canonical"] = True
                result = json.dumps(
                    result, ensure_ascii=False, sort_keys=True, separators=(",", ":")
                )
            if len(str(result)) > 1500:
                continue
            seen.add(identity)
            rows.append(
                dict(
                    file=file,
                    imp=imp + 1,
                    start=start + 1,
                    end=end + 1,
                    text=quote,
                    label=label,
                    call=call,
                    expected=result,
                )
            )
    return rows
