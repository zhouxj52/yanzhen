"""Bind reusable examples to their public documentation. Never execute them here."""

from __future__ import annotations
import ast
import hashlib
import re
import textwrap
from collections import defaultdict
from .harness_fixtures import catalog


def discover(path, content, packages, safe):
    blocks = []
    fingerprint = hashlib.sha256(content).hexdigest()
    # Match the line boundaries used by source review, without changing the
    # byte digest of Windows or mixed-line-ending documents.
    text = (
        content.decode("utf-8-sig", errors="replace")
        .replace("\r\n", "\n")
        .replace("\r", "\n")
    )
    for start, raw in python_blocks(text):
        if not raw or not safe(raw):
            continue
        code = textwrap.dedent(raw)
        try:
            nodes = ast.parse(code).body
            parts = {ast.unparse(part) for node in nodes for part in split(node)}
        except (SyntaxError, ValueError, TypeError, RecursionError, OverflowError):
            continue
        blocks.append(
            (
                code,
                parts,
                dict(
                    path=path,
                    line=start,
                    end=start + raw.count("\n"),
                    quote=raw,
                    sha256=fingerprint,
                ),
            )
        )
    result = []
    for item in catalog([c for c, _, _ in blocks], packages):
        need = {ast.unparse(n) for n in ast.parse(item["code"]).body}
        refs = []
        for _, parts, ref in blocks:
            if need & parts:
                refs.append(ref)
                need -= parts
        if not need and refs and safe(item["code"]):
            result.append(dict(**item, refs=refs))
    return result


def split(node):
    if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
        yield node
    if isinstance(node, ast.Import):
        for alias in node.names:
            yield ast.Import([alias])
    if isinstance(node, ast.ImportFrom):
        for alias in node.names:
            yield ast.ImportFrom(node.module, [alias], node.level)


def available(items):
    by_name = defaultdict(dict)
    for item in items:
        by_name[item["name"]][item["code"]] = item
    return {
        name: next(iter(group.values()))
        for name, group in by_name.items()
        if len(group) == 1
    }


def select(packet, program):
    items = packet.get("inputs", [])
    if not items:
        return {}
    refs = available(items)
    nodes = list(ast.walk(ast.parse(program)))
    # Never shadow a name the test imports or defines itself.
    bound = {
        n.id for n in nodes if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)
    }
    bound.update(
        n.asname or n.name.split(".")[0] for n in nodes if isinstance(n, ast.alias)
    )
    names = {
        n.id for n in nodes if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)
    } - bound
    return {name: refs[name]["code"] for name in sorted(names & refs.keys())}


def validate(packet):
    for item in packet.get("inputs", []):
        refs = item["refs"]
        if not refs or len({(r["path"], r["sha256"]) for r in refs}) != 1:
            raise ValueError("示例输入不能跨文档拼接")
        programs = [textwrap.dedent(r["quote"]) for r in refs]
        if {"name": item["name"], "code": item["code"]} not in catalog(
            programs, packet["packages"]
        ):
            raise ValueError("示例输入与其文档原件不符")


def rst_blocks(body):
    """Read explicitly typed reStructuredText code directives with source lines."""
    lines = body.splitlines()
    i = 0
    while i < len(lines):
        m = re.fullmatch(
            r"([ \t]*)\.\.\s+(?:(?:code|code-block|sourcecode)::\s*(python3?|py|pycon|doctest)|doctest::)\s*",
            lines[i],
            re.I,
        )
        i += 1
        if not m:
            continue
        indent = len(m[1].expandtabs())
        while i < len(lines) and (
            not lines[i].strip()
            or (
                len(lines[i].expandtabs()) - len(lines[i].lstrip()) > indent
                and re.match(r"^\s+:\S+:", lines[i])
            )
        ):
            i += 1
        start = i
        while i < len(lines) and (
            not lines[i].strip()
            or len(lines[i].expandtabs()) - len(lines[i].expandtabs().lstrip()) > indent
        ):
            i += 1
        raw = "\n".join(lines[start:i]).rstrip("\n")
        if raw:
            yield start + 1, (m[2] or "doctest").lower(), raw


def python_blocks(body):
    for m in re.finditer(
        r"(?im)^[ \t]*(```|~~~)(?:python3?|py)[ \t]*\n([\s\S]*?)^[ \t]*\1[ \t]*$", body
    ):
        yield body.count("\n", 0, m.start(2)) + 1, m[2].rstrip("\n")
    for start, lang, raw in rst_blocks(body):
        if lang in ("py", "python", "python3"):
            yield start, raw
