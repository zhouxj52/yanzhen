"""Load only static reference data declared by the application's own setup tasks."""

import ast
import hashlib
import json
import re
from pathlib import Path


def declarations(root):
    sources = (
        p
        for p in root.rglob("tasks.py")
        if not {"tests", "test", "node_modules", "vendor"}.intersection(p.parts)
    )
    for path in sorted(sources):
        if path.is_symlink() or not path.resolve().is_relative_to(root):
            continue
        try:
            tree = ast.parse(path.read_bytes())
        except (SyntaxError, ValueError, RecursionError):
            continue
        for task in tree.body:
            if not isinstance(task, ast.FunctionDef) or not re.fullmatch(
                "(?:load|install|init|import|seed)_(?:fixtures|data|initial_data)",
                task.name,
            ):
                continue
            for statement in task.body:
                if not isinstance(statement, ast.Expr) or not isinstance(
                    statement.value, ast.Call
                ):
                    continue
                call = statement.value
                if (
                    not isinstance(call.func, ast.Name)
                    or call.func.id != "call_command"
                    or len(call.args) != 2
                    or call.keywords
                ):
                    continue
                if not all(
                    isinstance(n, ast.Constant) and type(n.value) is str
                    for n in call.args
                ):
                    continue
                op, filename = (n.value for n in call.args)
                if op == "loaddata" and re.fullmatch(r"[\w-]+\.json", filename):
                    yield str(path.relative_to(root)), statement.lineno, filename


def allowed(raw):
    rows = json.loads(raw)
    if not isinstance(rows, list) or not rows:
        return False
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("fields"), dict):
            return False
        if not re.fullmatch(r"\w+\.\w+", str(row.get("model", ""))):
            return False
        if re.search(
            r"(?i)user|account|session|token|permission|secret|key|credential|password|^auth\.",
            row["model"],
        ):
            return False
        if any(
            re.search(
                "(?i)password|token|secret|credential|session|api_key|is_superuser|is_staff",
                k,
            )
            for k in row["fields"]
        ):
            return False
    return True


def load(root, call_command, transaction):
    files = {}
    for p in root.glob("**/fixtures/*.json"):
        if p.is_file() and not p.is_symlink() and p.resolve().is_relative_to(root):
            files.setdefault(p.name, []).append(p)
    results = []
    seen = set()
    for source, line, name in declarations(root):
        if name in seen:
            continue
        seen.add(name)
        row = {
            "command": "loaddata",
            "source": source,
            "line": line,
            "file": name,
            "status": "missing_or_ambiguous",
        }
        results.append(row)
        if len(files.get(name, [])) != 1:
            continue
        path = files[name][0]
        try:
            raw = path.read_bytes()
            row.update(
                file=str(path.relative_to(root)), sha256=hashlib.sha256(raw).hexdigest()
            )
            if not allowed(raw):
                row["status"] = "excluded"
                continue
            with transaction.atomic():
                call_command("loaddata", str(path), verbosity=0)
            row["status"] = "invoked"
        except Exception as exc:
            row["status"] = type(exc).__name__
    return results
