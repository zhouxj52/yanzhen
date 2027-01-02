"""Validate the origin of a model's Python readouts without executing its code.

This is deliberately a proof over an auditable subset, not a Python interpreter
or a sandbox. The guest still runs in isolation. A witness ties values to source
call sites. It does not decide that the business rule itself is justified.
"""

from __future__ import annotations

import ast
import hashlib
import json
import keyword
from collections import Counter
from typing import NamedTuple

# A few offline helpers may prepare inputs but cannot supply project evidence.
_HELPERS = {
    "asyncio",
    "datetime",
    "decimal",
    "json",
    "math",
    "collections",
    "enum",
    "typing",
    "uuid",
    "time",
    "fractions",
    "re",
    "dataclasses",
    "itertools",
    "string",
    "functools",
    "base64",
    "io",
}
# A normal list/dict mutation has no source call. The same method name on a
# project object is allowed only when the guest observed its implementation.
_MUTATIONS = frozenset(
    [
        "append",
        "extend",
        "update",
        "remove",
        "insert",
        "clear",
        "pop",
        "popitem",
        "reverse",
        "sort",
        "add",
        "setdefault",
        "discard",
        "difference_update",
        "intersection_update",
        "symmetric_difference_update",
    ]
)
_CONSTRUCTORS = {"__init__", "__new__", "__post_init__", "model_post_init"}
_UNKNOWN = object()


class _Read(NamedTuple):
    package: str = ""
    path: tuple = ()
    point: tuple = ()
    attribute: tuple = ()
    supplied: bool = False
    literal: object = _UNKNOWN
    # A locally assembled container can carry references to project objects.
    # Do not treat the container itself as a new project read.
    members: dict | None = None
    via_container: bool = False


def _point(n):
    return n.lineno, n.col_offset, n.end_lineno, n.end_col_offset


def _require(ok, reason):
    if not ok:
        raise ValueError(reason)


def _select(v, kind, name, point=()):
    if kind == "index" and v.members is not None:
        # A container can be changed between assignment and lookup. Keep the
        # identity to detect writes through aliases, never as fresh evidence.
        _require(
            _UNKNOWN not in v.members,
            "本地容器已被修改，无法确定别名来源，请直接引用原读数",
        )
        return v.members.get(name, _Read())._replace(via_container=True)
    return v._replace(
        path=(*v.path, (kind, name)),
        attribute=point,
        supplied=False,
        literal=_UNKNOWN,
        members=v.members if kind == "field" and name in _MUTATIONS else None,
    )


def _identity(read, check=None):
    """Normalize equivalent views of a field before checking independence."""
    path = tuple(
        ("index", key) if kind == "field" else (kind, key) for kind, key in read.path
    )
    if check and check.get("format") == "json":
        path += (("index", check["field"]),)
    return read.point, path


def _type_projection(node):
    """Only the exact top-level dictionary value type(result).__name__."""
    return (
        isinstance(node, ast.Attribute)
        and node.attr == "__name__"
        and isinstance(node.value, ast.Call)
        and isinstance(node.value.func, ast.Name)
        and node.value.func.id == "type"
        and len(node.value.args) == 1
        and not isinstance(node.value.args[0], ast.Starred)
        and not node.value.keywords
    )


class _Program:
    def __init__(self, code, packages, inputs=(), *, public_type=False, advanced=False, delegated=False):
        _require(type(code) is str and code.strip(), "缺少可核对的 Python 程序")
        _require(not isinstance(packages, str) and packages, "缺少当前材料对应的本地包")
        self.packages = {p.split(".")[0] for p in packages if isinstance(p, str)}
        self.env = {name: _Read() for name in inputs}
        tree = ast.parse(code)
        self.flag_reads = {}
        self.tallies = {}
        self.handlers = {}
        self.hooks = {}
        self.request_sites = {
            _point(n): n for n in ast.walk(tree) if isinstance(n, ast.Call)
        }
        self.delegated = delegated
        self.forwarded = []
        self.faults = {}
        self.callback_inputs = set()
        self.fixture_callbacks = {}
        self.advanced = advanced
        self.decodes = {}
        self.permitted_projections = set()
        self.deferred_types = set()
        # A zero-argument lambda can refer to a class defined later. Admit
        # only a unique module-level declaration. Its base and every field
        # still have to pass the same validation as earlier declarations.
        self.project_types = {n.name for n in tree.body if isinstance(n, ast.ClassDef) and n.bases}
        self.definitions = Counter(n.name for n in tree.body if isinstance(
            n, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)
        ))
        self.bound_names = tuple(
            n for n in ast.walk(tree) if isinstance(n, (ast.Name, ast.alias))
        )
        if advanced:
            # Permit lambda x: x.attr as a *project field input*. Its return
            # can never be a standalone witness, or implement a transformation.
            for cls in tree.body:
                if not isinstance(cls, ast.ClassDef) or not cls.bases:
                    continue
                for declaration in cls.body:
                    if not isinstance(declaration, ast.Assign) or not isinstance(
                        declaration.value, ast.Call
                    ):
                        continue
                    for arg in [
                        *declaration.value.args,
                        *(k.value for k in declaration.value.keywords),
                    ]:
                        if (
                            isinstance(arg, ast.Lambda)
                            and not list(ast.iter_child_nodes(arg.args))
                            and isinstance(arg.body, ast.Call)
                            and isinstance(arg.body.func, ast.Name)
                            and not arg.body.args
                            and not arg.body.keywords
                        ):
                            self.deferred_types.add(arg)
                        elif isinstance(arg, ast.Lambda) and self._projection(
                            ast.FunctionDef(
                                name="project",
                                args=arg.args,
                                body=[ast.Return(value=arg.body)],
                                decorator_list=[],
                                returns=None,
                                type_params=[],
                            )
                        ):
                            self.permitted_projections.add(arg)
        self.methods = {}
        self.accessors = {}
        self.actions = {}
        self.guards = set()
        self.identities = {}
        self.mutations = {}
        self.arguments = {}
        self.runners = {}
        _require(
            tree.body
            and isinstance(tree.body[-1], ast.Expr)
            and isinstance(tree.body[-1].value, ast.Dict),
            "请以非空字典字面量返回各步骤原始值",
        )
        last = tree.body[-1].value
        self.terminal = last
        projections = {
            v for v in last.values if public_type is True and _type_projection(v)
        }
        builtin_names = {v.value.func for v in projections}
        self.typenames = set()
        if public_type is True:
            _require("type" not in self.env, "预置输入不得覆盖 type")
        self.sites = Counter(
            n.lineno
            for n in ast.walk(tree)
            if isinstance(n, ast.Call) and n.func not in builtin_names
        )
        for node in ast.walk(tree):
            if public_type is True:
                # Check the entire tree, including annotations and unused calls.
                if isinstance(node, ast.Name) and node.id == "type":
                    _require(
                        node in builtin_names,
                        "type 只允许直接读取最终返回类型，不得覆盖或转交",
                    )
                if isinstance(node, ast.alias):
                    _require(
                        (node.asname or node.name.split(".")[0]) != "type",
                        "导入不得覆盖 type",
                    )
                if projections and isinstance(node, ast.ImportFrom):
                    _require(
                        not any(
                            part.startswith("_")
                            for part in (node.module or "").split(".")
                        ),
                        "只允许导入公开接口",
                    )
            if isinstance(node, ast.Attribute):
                _require(
                    node in projections or not node.attr.startswith("_"),
                    "只允许调用公开接口或读取公开字段",
                )
            if isinstance(node, ast.Name):
                _require(not node.id.startswith("__"), "禁止访问解释器内部名称")
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                _require(
                    node.func.id
                    not in {
                        "getattr",
                        "setattr",
                        "delattr",
                        "exec",
                        "eval",
                        "compile",
                        "open",
                        "globals",
                        "locals",
                        "vars",
                        "breakpoint",
                        "input",
                        "print",
                    },
                    "请使用直接调用及返回值，不能动态读写、打印或执行外部程序",
                )
            _require(
                node in self.permitted_projections
                or node in self.deferred_types
                or not isinstance(
                    node,
                    (
                        ast.Lambda,
                        ast.NamedExpr,
                        ast.ListComp,
                        ast.SetComp,
                        ast.DictComp,
                        ast.GeneratorExp,
                        ast.Yield,
                        ast.YieldFrom,
                    ),
                ),
                "请使用直接的顺序调用和独立赋值，不能自己实现目标逻辑",
            )
        for statement in tree.body[:-1]:
            self._track_mutations(statement)
            self._statement(statement)
        self._track_mutations(last)
        self.outputs = {}
        self.vectors = {}
        self.fixed = {}
        if advanced and self.fixture_callbacks:
            from .harness_predicates import fixed_inputs

            self.fixed = fixed_inputs(code)
        for k, v in zip(last.keys, last.values):
            _require(
                isinstance(k, ast.Constant)
                and type(k.value) is str
                and k.value.strip()
                and k.value not in self.outputs,
                "每个观测必须使用唯一、非空的字符串键，不能展开或覆盖",
            )
            if (
                advanced
                and isinstance(v, ast.Call)
                and isinstance(v.func, ast.Name)
                and v.func.id == "callback_count"
                and v.func.id not in self.env
            ):
                _require(
                    not self.faults
                    and len(v.args) == 2
                    and not v.keywords
                    and isinstance(v.args[0], ast.Name)
                    and (isinstance(v.args[1], ast.Name) or
                         (isinstance(v.args[1], ast.Attribute) and
                          isinstance(v.args[1].value, ast.Name))),
                    "调用计数需提供实际响应和被观察的回调名",
                )
                response, handler = v.args
                read = self._read(response)
                if isinstance(handler, ast.Attribute):
                    owner = handler.value.id
                    _require(self.definitions[owner] == 1 and not any(
                        isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store) and n.id == owner
                        or isinstance(n, ast.alias) and (n.asname or n.name.split(".")[0]) == owner
                        for n in self.bound_names
                    ), "带钩子的类型必须唯一且不能重新绑定")
                    entry = self.hooks.get((owner, handler.attr))
                else:
                    owner = handler.id
                    entry = self.handlers.get(owner)
                _require(
                    entry
                    and self.env.get(owner) is entry[1]
                    and read.point
                    and not read.path
                    and not read.via_container
                    and read.point[0] > entry[0],
                    "须先定义回调，再读取真实操作的直接返回值",
                )
                self.tallies[k.value] = (_point(v), entry[0])
                self.outputs[k.value] = read._replace(path=(("callback", entry[0]),))
                continue
            if (
                advanced
                and isinstance(v, ast.Call)
                and isinstance(v.func, ast.Name)
                and v.func.id == "response_flags"
                and v.func.id not in self.env
            ):
                _require(
                    len(v.args) == 1 and not v.keywords, "响应属性只接收一个实际响应"
                )
                read = self._read(v.args[0])
                _require(
                    read.point and not read.path and not read.via_container,
                    "响应必须直接来自项目调用",
                )
                _require(not self.faults, "故障回调须用错误状态复核")
                self.flag_reads[k.value] = _point(v)
                self.outputs[k.value] = read._replace(path=(("flags", "names"),))
                continue
            if (
                advanced
                and isinstance(v, ast.IfExp)
                and isinstance(v.test, ast.Name)
                and isinstance(v.orelse, ast.Constant)
                and v.orelse.value is None
            ):
                root = v.body
                while isinstance(root, (ast.Attribute, ast.Subscript)):
                    root = root.value
                _require(
                    isinstance(root, ast.Name)
                    and root.id == v.test.id
                    and root is not v.body,
                    "保护条件须与同一字段的根对象一致",
                )
                self.guards.add(k.value)
                v = v.body
            if (
                advanced
                and isinstance(v, ast.Compare)
                and len(v.ops) == 1
                and isinstance(v.ops[0], (ast.Is, ast.IsNot))
            ):
                _require(
                    all(isinstance(n, ast.Name) for n in (v.left, v.comparators[0])),
                    "身份只能比较两个项目对象",
                )
                left, right = self._read(v.left), self._read(v.comparators[0])
                _require(
                    left.point
                    and right.point
                    and left.point != right.point
                    and left.package
                    and left.package == right.package
                    and not left.via_container
                    and not right.via_container,
                    "身份检查需要两次独立的项目操作",
                )
                self.identities[k.value] = right
                self.outputs[k.value] = left
            elif v in projections:
                read = self._read(v.value.args[0])
                _require(
                    read.point
                    and not read.via_container
                    and all(
                        kind in ("field", "index")
                        and not (type(key) is str and key.startswith("_"))
                        for kind, key in read.path
                    ),
                    "类型名必须直接来自项目调用返回值或其公开字段，禁止本地构造或计算",
                )
                self.typenames.add(k.value)
                # A property getter on a locally constructed object is not a
                # witness for the business call producing the requested type.
                self.outputs[k.value] = read._replace(attribute=())
            else:
                self.outputs[k.value] = self._read(v)
                # An exact list of fields can be checked in order if each
                # element is bound to a distinct projection of the same read.
                # Never accept a list of constants or an assigned container.
                if advanced and isinstance(v, ast.List) and v.elts:
                    parts = [
                        self.outputs[k.value].members[i] for i in range(len(v.elts))
                    ]
                    if all(
                        r.point
                        and r.path
                        and not r.via_container
                        and r.point == parts[0].point
                        for r in parts
                    ) and len({repr(r.path) for r in parts}) == len(v.elts):
                        self.vectors[k.value] = parts
        _require(self.outputs, "未返回任何观测")

    def _track_mutations(self, statement):
        # Search arguments and ignored expressions too. A fixture can otherwise
        # overwrite a genuine result via e.g. prepare(row.update({...})).
        for node in ast.walk(statement):
            if not isinstance(node, ast.Call):
                continue
            if isinstance(node.func, ast.Attribute) and node.func.attr in _MUTATIONS:
                method = self._read(node.func)
            elif isinstance(node.func, ast.Name) and node.func.id in self.env:
                method = self.env[node.func.id]
            elif isinstance(node.func, ast.Subscript):
                method = self._read(node.func)
            else:
                continue
            if (
                not method.path
                or method.path[-1][0] != "field"
                or method.path[-1][1] not in _MUTATIONS
            ):
                continue
            if method.members is not None:
                # A stale mapping must not vouch for provenance after insert,
                # reverse, update etc. All aliases share this dictionary.
                method.members[_UNKNOWN] = _Read()
            if method.point:
                self.mutations.setdefault(method.point, []).append(
                    _Read(package=method.package, point=_point(node))
                )

    @staticmethod
    def _projection(fn, *, method=False):
        # Input adapters may project a supplied public field. No constants,
        # calls, state, policy, computed return values or side effects.
        if (
            not isinstance(fn, ast.FunctionDef)
            or fn.name.startswith("_")
            or fn.returns
            or fn.decorator_list
            or getattr(fn, "type_params", None)
            or fn.args.vararg
            or fn.args.kwarg
            or fn.args.defaults
            or fn.args.kwonlyargs
            or fn.args.posonlyargs
            or len(fn.args.args) != (2 if method else 1)
            or any(arg.annotation for arg in fn.args.args)
            or len(fn.body) != 1
            or not isinstance(fn.body[0], ast.Return)
        ):
            return False
        r = fn.body[0].value
        if (
            isinstance(r, ast.Subscript)
            and isinstance(r.slice, ast.Constant)
            and type(r.slice.value) is str
            and r.slice.value.isidentifier()
            and not r.slice.value.startswith("_")
        ) or (isinstance(r, ast.Attribute) and not r.attr.startswith("_")):
            return isinstance(r.value, ast.Name) and r.value.id == fn.args.args[-1].arg
        return False

    @staticmethod
    def _passive_forward(fn):
        """A callback may acknowledge and relay a field from the same peer.
        No stored values, alternate outputs, computed answers or reassignment.
        """
        if (
            not isinstance(fn, ast.AsyncFunctionDef)
            or len(fn.args.args) != 1
            or fn.args.vararg
            or fn.args.kwarg
            or fn.args.kwonlyargs
            or fn.args.posonlyargs
            or len(fn.body) not in (1, 2, 3)
        ):
            return False
        peer = fn.args.args[0].arg
        body = fn.body
        last = body[-1]
        if isinstance(last, ast.Expr) and isinstance(last.value, ast.Await):
            closing = last.value.value
            if (
                isinstance(closing, ast.Call)
                and not closing.args
                and not closing.keywords
                and isinstance(closing.func, ast.Attribute)
                and closing.func.attr == "close"
                and isinstance(closing.func.value, ast.Name)
                and closing.func.value.id == peer
            ):
                body = body[:-1]
        if len(body) not in (1, 2):
            return False
        for i, statement in enumerate(body):
            if not (
                isinstance(statement, ast.Expr)
                and isinstance(statement.value, ast.Await)
            ):
                return False
            call = statement.value.value
            if not (
                isinstance(call, ast.Call)
                and not call.keywords
                and isinstance(call.func, ast.Attribute)
                and isinstance(call.func.value, ast.Name)
                and call.func.value.id == peer
            ):
                return False
            if i != len(body) - 1:
                if call.args or call.func.attr not in {"accept", "open", "start"}:
                    return False
                continue
            if (
                call.func.attr
                not in {
                    "send",
                    "send_text",
                    "send_bytes",
                    "send_json",
                    "write",
                    "reply",
                }
                or len(call.args) != 1
            ):
                return False
            value = call.args[0]
            if not isinstance(value, (ast.Attribute, ast.Subscript)):
                return False
            while isinstance(value, (ast.Attribute, ast.Subscript)):
                if isinstance(value, ast.Attribute) and value.attr.startswith("_"):
                    return False
                if isinstance(value, ast.Subscript) and not (
                    isinstance(value.slice, ast.Constant)
                    and type(value.slice.value) in (str, int)
                ):
                    return False
                value = value.value
            return isinstance(value, ast.Name) and value.id == peer
        return False

    def _fault_input(self, fn):
        # An unconditional synthetic fault is an input. It never authorizes a
        # raises check, and its contents cannot serve as the oracle.
        if len(fn.body) != 1 or not isinstance(fn.body[0], ast.Raise):
            return False
        node = fn.body[0]
        call = node.exc
        if not (
            node.cause is None
            and isinstance(call, ast.Call)
            and isinstance(call.func, ast.Name)
            and call.func.id
            in {"RuntimeError", "ValueError", "PermissionError", "TimeoutError"}
            and call.func.id not in self.env
            and call.func.id != fn.name
            and not call.keywords
            and not call.args
            and not any(
                isinstance(n, ast.arg) and n.arg == call.func.id
                for n in ast.walk(fn.args)
            )
        ):
            return False
        self.faults[_point(node)] = call.func.id
        self.fixture_callbacks[fn.name] = fn.lineno
        return True

    def _response_method(self, fn, owner):
        """Allow a passive handler supplied to a project class.

        The method has no test logic, mutable state, decorators or reference
        to the receiver.  The same fixture restrictions apply as for a
        free function.  It never counts as a call into the package.
        """
        if not (isinstance(fn,(ast.FunctionDef,ast.AsyncFunctionDef))
                and not fn.name.startswith("_") and not fn.decorator_list
                and not fn.returns and not getattr(fn,"type_params",None)
                and len(fn.args.args)==2 and not fn.args.defaults
                and not fn.args.kw_defaults and not fn.args.kwonlyargs
                and not fn.args.vararg and not fn.args.kwarg and not fn.args.posonlyargs
                and all(not a.annotation for a in fn.args.args)
                and len(fn.body)==1 and isinstance(fn.body[0],ast.Return)
                and isinstance(fn.body[0].value,ast.Call)):
            return False
        receiver,request=fn.args.args
        if receiver.arg==request.arg or any(isinstance(n,ast.Name) and n.id==receiver.arg for n in ast.walk(fn.body[0])):
            return False
        import copy
        view=copy.copy(fn)
        view.args=copy.copy(fn.args)
        view.args.args=[request]
        view.name=owner+"."+fn.name
        return self._response_callback(view)

    def _response_callback(self, fn):
        """A passive projection, or a synthetic input for a transport test."""
        if (
            len(fn.args.args) != 1
            or fn.args.vararg
            or fn.args.kwarg
            or fn.args.kwonlyargs
            or fn.args.posonlyargs
            or not isinstance(fn.body[-1], ast.Return)
        ):
            return False
        arg = fn.args.args[0].arg
        fixture = set()

        def literal(expr):
            if isinstance(expr, ast.Constant) and type(expr.value) in (
                str,
                bytes,
                bool,
                float,
                int,
            ):
                fixture.add(str(expr.value).casefold())
                return True
            if isinstance(expr, ast.Dict) and expr.keys:
                return all(
                    literal(k) and literal(v) for k, v in zip(expr.keys, expr.values)
                )
            if (
                isinstance(expr, ast.BinOp)
                and isinstance(expr.op, ast.Mult)
                and isinstance(expr.left, ast.Constant)
                and type(expr.left.value) in (str, bytes)
                and isinstance(expr.right, ast.Constant)
                and type(expr.right.value) is int
                and expr.right.value > 0
            ):
                return literal(expr.left)
            return False

        # Local aliases are immutable within this passive callback. They can
        # hold request projections or fixture inputs, never computed answers.
        aliases = {}

        def projection(expr):
            if isinstance(expr, ast.Name):
                return aliases.get(expr.id) == "projection"
            if isinstance(expr, ast.Dict):
                return bool(expr.keys) and all(
                    isinstance(k, ast.Constant)
                    and type(k.value) is str
                    and k.value.isidentifier()
                    and projection(v)
                    for k, v in zip(expr.keys, expr.values)
                )
            if not isinstance(expr, (ast.Attribute, ast.Subscript)):
                return False
            while isinstance(expr, (ast.Attribute, ast.Subscript)):
                if isinstance(expr, ast.Subscript) and not (
                    isinstance(expr.slice, ast.Constant)
                    and type(expr.slice.value) in (int, str)
                ):
                    return False
                expr = expr.value
            return isinstance(expr, ast.Name) and (
                expr.id == arg or aliases.get(expr.id) == "projection"
            )

        def null_projection(stmt):
            # An optional receiver may be absent. Only allow a null projection
            # with exactly the same shape and response type. No business values.
            if (
                not isinstance(stmt, ast.If)
                or stmt.orelse
                or len(stmt.body) != 1
                or not isinstance(stmt.body[0], ast.Return)
            ):
                return False
            cond = stmt.test
            if not (
                isinstance(cond, ast.Compare)
                and isinstance(cond.left, ast.Name)
                and aliases.get(cond.left.id) == "projection"
                and len(cond.ops) == 1
                and isinstance(cond.ops[0], ast.Is)
                and isinstance(cond.comparators[0], ast.Constant)
                and cond.comparators[0].value is None
            ):
                return False
            empty, full = stmt.body[0].value, fn.body[-1].value
            if not all(
                isinstance(x, ast.Call)
                and not x.keywords
                and len(x.args) == 1
                and isinstance(x.args[0], ast.Dict)
                for x in (empty, full)
            ):
                return False
            left, right = empty.args[0], full.args[0]
            return (
                ast.dump(empty.func) == ast.dump(full.func)
                and all(
                    isinstance(k, ast.Constant) and type(k.value) is str
                    for k in left.keys + right.keys
                )
                and [k.value for k in left.keys] == [k.value for k in right.keys]
                and all(
                    isinstance(v, ast.Constant) and v.value is None for v in left.values
                )
                and projection(right)
                and all(
                    any(
                        isinstance(n, ast.Name) and n.id == cond.left.id
                        for n in ast.walk(v)
                    )
                    for v in right.values
                )
            )

        for assign in fn.body[:-1]:
            if assign is fn.body[-2] and null_projection(assign):
                continue
            if not isinstance(assign, ast.Assign) or len(assign.targets) != 1:
                return False
            target = assign.targets[0]
            if isinstance(target, (ast.Tuple, ast.List)):
                # Destructuring is only a read. Reject dynamic/unpacked names,
                # duplicate aliases, defaults and any supplied/derived values.
                if not projection(assign.value) or not target.elts:
                    return False
                for element in target.elts:
                    if (
                        not isinstance(element, ast.Name)
                        or element.id == arg
                        or element.id in self.env
                        or element.id in aliases
                        or element.id.startswith("_")
                    ):
                        return False
                    aliases[element.id] = "projection"
                continue
            if isinstance(target, ast.Name):
                if (
                    target.id == arg
                    or target.id in self.env
                    or target.id in aliases
                    or target.id.startswith("_")
                ):
                    return False
                if projection(assign.value):
                    aliases[target.id] = "projection"
                elif literal(assign.value):
                    aliases[target.id] = "fixture"
                else:
                    return False
                continue
            if not (
                isinstance(target, ast.Subscript)
                and isinstance(target.value, ast.Attribute)
                and target.value.attr == "session"
                and isinstance(target.value.value, ast.Name)
                and target.value.value.id == arg
                and isinstance(target.slice, ast.Constant)
                and type(target.slice.value) is str
                and target.slice.value.isidentifier()
                and not target.slice.value.startswith("_")
                and literal(target.slice)
                and literal(assign.value)
            ):
                return False
        call = fn.body[-1].value
        if isinstance(call, ast.Call):
            if not (
                isinstance(call.func, ast.Name)
                and call.func.id in self.env
                and self.env[call.func.id].package
                and not self.env[call.func.id].point
                and call.func.id != arg
                and len(call.args)
                + sum(k.arg in ("content", "body") for k in call.keywords)
                == 1
            ):
                return False
            if not all(
                k.arg in ("content", "body")
                or k.arg in ("media_type", "content_type")
                and literal(k.value)
                or self.advanced
                and k.arg in ("status","status_code")
                and isinstance(k.value,ast.Constant)
                and type(k.value.value) is int
                and 100<=k.value.value<=599
                and literal(k.value)
                for k in call.keywords
            ):
                return False
            result = (
                call.args[0]
                if call.args
                else next(
                    k.value for k in call.keywords if k.arg in ("content", "body")
                )
            )
        else:
            result = call
        if self.delegated and isinstance(call,ast.Call) and len(call.args)==1:
            # Accept a projection through a target method only after execution.
            # No local concatenation, fallback literal or synthetic result.
            inner=result
            if (isinstance(inner,ast.Call) and isinstance(inner.func,ast.Name)
                    and inner.func.id=="str" and not inner.keywords and len(inner.args)==1):
                inner=inner.args[0]
            while isinstance(inner,ast.Attribute) and not inner.attr.startswith("_"):
                inner=inner.value
            if (isinstance(inner,ast.Call) and isinstance(inner.func,ast.Attribute)
                    and isinstance(inner.func.value,ast.Name) and inner.func.value.id==arg
                    and not inner.func.attr.startswith("_") and not fixture
                    and all(isinstance(v,ast.Constant) for v in inner.args)
                    and all(k.arg and isinstance(k.value,ast.Constant) for k in inner.keywords)):
                self.forwarded.append((_point(inner),inner.func.attr,_point(result),fn.lineno))
                return True
        if (
            not projection(result)
            and not (
                isinstance(result, ast.Name) and aliases.get(result.id) == "fixture"
            )
            and not literal(result)
        ):
            return False
        if fixture:
            self.callback_inputs.update(fixture)
            self.fixture_callbacks[fn.name] = fn.lineno
        return True

    def _transport_result(self, check, read):
        # A static response cannot vouch for the body, references or a status
        # explicitly set in the fixture. Only inspect generated transport fields.
        path = read.path
        name = next((v for k, v in path if k == "field"), None)
        headers = name == "headers"
        ok = name in ("status_code", "status") and check.get("expected") not in (
            200,
            "200",
        )
        if ok and self.advanced:
            # A successful inequality could describe the injected status
            # alone. Only an explicitly different response is evidence.
            ok = (check.get("op") == "eq" and type(check.get("expected")) is int
                  and 100 <= check["expected"] <= 599
                  and len(path)==1 and not {"field","format"}.intersection(check))
        if read.path == (("flags", "names"),):
            # Only names from the driver's single-header projection are
            # observable. No callback-controlled raw headers are allowed.
            ok = check["left"] in self.flag_reads
        if headers:
            keys = [v for k, v in path if k == "index" and isinstance(v, str)]
            ok = bool(keys) and keys[-1].casefold() not in self.callback_inputs
        expected = check.get("expected")
        _require(
            ok
            and "right" not in check
            and (
                expected is not None
                or (
                    self.advanced
                    and headers
                    and check.get("op") == "eq"
                    and "expected" in check
                    and not {"field", "format"}.intersection(check)
                    and read.attribute
                    and any(
                        n.get("op") == "eq"
                        and n.get("left") != check.get("left")
                        and self.outputs.get(n.get("left"), _Read()).point
                        not in ((), read.point)
                        and self.outputs[n["left"]].path == read.path
                        and type(n.get("expected", self.fixed.get(n.get("right"))))
                        is str
                        and bool(n.get("expected", self.fixed.get(n.get("right"))))
                        for n in self.comparisons
                    )
                )
            )
            and str(expected).casefold() not in self.callback_inputs
            and read.point
            and read.point[0] > max(self.fixture_callbacks.values()),
            f"{check['left']} 预设回调内容仅可作为输入，必须读取项目产生的响应头或非默认状态，不能断言回调自己的值。方法调用请直接引用 callback_count",
        )

    @staticmethod
    def _passive_hook(fn, declared):
        args = fn.args
        if (len(fn.decorator_list) != 1 or fn.name.startswith("_")
                or getattr(fn, "type_params", None) or fn.returns
                or args.vararg or args.posonlyargs or args.defaults or args.kwonlyargs
                or len(args.args) < 2 or len(fn.body) != 1
                or any(arg.annotation for arg in ast.walk(args) if isinstance(arg, ast.arg))):
            return False
        dec = fn.decorator_list[0]
        if isinstance(dec, ast.Call):
            if dec.args or any(not kw.arg or kw.arg.startswith("_")
                               or not isinstance(kw.value, ast.Constant)
                               or type(kw.value.value) not in (bool, str, int)
                               for kw in dec.keywords):
                return False
            dec = dec.func
        ret = fn.body[0]
        return (declared(dec) and isinstance(ret, ast.Return)
                and isinstance(ret.value, ast.Name)
                and ret.value.id == args.args[1].arg)

    @staticmethod
    def _plain_fixture(node):
        """Plain samples contain only empty signatures and direct field copies."""
        if (
            node.bases
            or node.keywords
            or node.decorator_list
            or getattr(node, "type_params", None)
            or node.name.startswith("_")
            or node.name
            in {
                "type",
                "len",
                "dict",
                "list",
                "tuple",
                "str",
                "int",
                "float",
                "bool",
                "bytes",
                "set",
                "range",
                "sorted",
                "frozenset",
                "bytearray",
            }
        ):
            return False
        names = set()
        for fn in node.body:
            if (
                not isinstance(fn, ast.FunctionDef)
                or fn.returns
                or fn.decorator_list
                or getattr(fn, "type_params", None)
                or fn.args.vararg
                or fn.args.kwarg
                or fn.args.defaults
                or fn.args.kwonlyargs
                or fn.args.posonlyargs
                or not fn.args.args
                or fn.args.args[0].arg != "self"
                or any(a.annotation for a in fn.args.args)
                or fn.name in names
            ):
                return False
            names.add(fn.name)
            if fn.name != "__init__":
                if (
                    fn.name.startswith("_")
                    or len(fn.body) != 1
                    or not isinstance(fn.body[0], ast.Pass)
                ):
                    return False
                continue
            fields = {a.arg for a in fn.args.args[1:]}
            for line in fn.body:
                if (
                    not isinstance(line, ast.Assign)
                    or len(line.targets) != 1
                    or not isinstance(line.value, ast.Name)
                ):
                    return False
                target = line.targets[0]
                if not (
                    isinstance(target, ast.Attribute)
                    and isinstance(target.value, ast.Name)
                    and target.value.id == "self"
                    and target.attr == line.value.id
                    and not target.attr.startswith("_")
                    and target.attr in fields
                ):
                    return False
                fields.remove(target.attr)
            if fields:
                return False
        return True

    def _statement(self, node):
        if self.advanced and isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            _require(
                not any(
                    a.arg == "__yz_entered__"
                    for a in ast.walk(node.args)
                    if isinstance(a, ast.arg)
                ),
                "回调参数不能遮盖内置观测器",
            )
            _require(
                not node.decorator_list
                and not node.returns
                and not getattr(node, "type_params", None)
                and not node.args.defaults
                and not any(node.args.kw_defaults)
                and all(
                    not param.annotation
                    for param in ast.walk(node.args)
                    if isinstance(param, ast.arg)
                )
                and not node.name.startswith("_")
                and node.name not in self.env
                and (
                    len(node.body) == 1
                    and (isinstance(node.body[0], ast.Pass) or self._projection(node))
                    or self._response_callback(node)
                    or self._passive_forward(node)
                    or self._fault_input(node)
                ),
                "仅可定义空函数或直接读取输入公开字段的回调，不能实现被测逻辑",
            )
            self.env[node.name] = _Read()
            self.handlers[node.name] = (node.lineno, self.env[node.name])
            return
        if self.advanced and isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                ctx = item.context_expr
                source = self._read(ctx)
                _require(
                    isinstance(ctx, ast.Call) and source.point and source.package,
                    "上下文必须由项目公开调用产生",
                )
                if item.optional_vars:
                    self._assign(item.optional_vars, _Read(package=source.package))
            for step in node.body:
                _require(
                    isinstance(step, (ast.Assign, ast.Expr, ast.With, ast.AsyncWith)),
                    "上下文内仅允许顺序操作",
                )
                self._statement(step)
            return
        if self.advanced and isinstance(node, ast.ClassDef):
            if (
                not node.bases
                and node.name not in self.env
                and self._plain_fixture(node)
            ):
                self.env[node.name] = _Read()
                return
            _require(
                len(node.bases) == 1
                and not node.keywords
                and not node.decorator_list
                and not getattr(node, "type_params", None)
                and not node.name.startswith("_")
                and node.name not in self.env,
                "测试数据类须直接继承一个公开项目类型",
            )

            def declared(n):
                while isinstance(n, ast.Attribute):
                    n = n.value
                return (
                    isinstance(n, ast.Name)
                    and n.id in self.env
                    and self.env[n.id].package
                    and not self.env[n.id].point
                )

            _require(declared(node.bases[0]), "只允许继承项目直接导入的类型")
            base = self._read(node.bases[0])
            names = set()
            for stmt in node.body:
                # Decorated methods serve solely as observation points. They
                # cannot compute a result, assign state, or synthesize a value.
                if isinstance(stmt, ast.FunctionDef) and stmt.decorator_list:
                    _require(self._passive_hook(stmt, declared) and stmt.name not in names,
                             "项目装饰器下的方法只能原样返回传入参数。用 callback_count(操作结果, 类名.方法名) 观察调用，不可在方法内计算、记录状态或伪造结果")
                    names.add(stmt.name)
                    self.hooks[(node.name, stmt.name)] = (stmt.lineno, base)
                    continue
                if self.advanced and self._response_method(stmt,node.name):
                    _require(stmt.name not in names, "同名声明")
                    names.add(stmt.name)
                    self.hooks[(node.name, stmt.name)] = (stmt.lineno, base)
                    continue
                if self._projection(stmt, method=True):
                    _require(stmt.name not in names, "同名声明")
                    names.add(stmt.name)
                    continue
                _require(
                    isinstance(stmt, ast.Assign)
                    and len(stmt.targets) == 1
                    and isinstance(stmt.targets[0], ast.Name)
                    and not stmt.targets[0].id.startswith("_")
                    and stmt.targets[0].id not in names
                    and isinstance(stmt.value, ast.Call)
                    and declared(stmt.value.func),
                    "数据类只允许声明项目字段和单字段输入回调，不能包含计算逻辑",
                )
                names.add(stmt.targets[0].id)
                for fn in ast.walk(stmt.value):
                    if fn in self.deferred_types:
                        # Late resolution does not permit rebinding.
                        name = fn.body.func.id
                        _require(
                            name in self.project_types
                            and self.definitions[name] == 1
                            and not any(
                                (
                                    isinstance(n, ast.Name)
                                    and isinstance(n.ctx, ast.Store)
                                    and n.id == name
                                )
                                or (
                                    isinstance(n, ast.alias)
                                    and (n.asname or n.name.split(".")[0]) == name
                                )
                                for n in self.bound_names
                            ),
                            "延迟构造只能引用唯一声明且未重新绑定的项目数据类型",
                        )
                _require(
                    all(
                        not isinstance(x, ast.Call) or declared(x.func)
                        or any(x is fn.body for fn in self.deferred_types)
                        for x in ast.walk(stmt.value)
                    ),
                    "声明仅允许公开字段构造",
                )
                self._read(stmt.value)
            self.env[node.name] = base
            return
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                package = (
                    node.module if isinstance(node, ast.ImportFrom) else alias.name
                ) or ""
                root = package.split(".")[0]
                _require(
                    not getattr(node, "level", 0)
                    and alias.name != "*"
                    and not any(n.startswith("_") for n in alias.name.split("."))
                    and root in self.packages | _HELPERS,
                    f"第 {node.lineno} 行需使用本地公开接口，避免外部导入或替代实现",
                )
                name = alias.asname or alias.name.split(".")[0]
                _require(
                    not (
                        self.advanced
                        and name == "response_flags"
                        and any(
                            isinstance(v, ast.Call)
                            and isinstance(v.func, ast.Name)
                            and v.func.id == name
                            for v in self.terminal.values
                        )
                    ),
                    "项目导入不得遮盖响应属性读取工具，请为导入指定别名",
                )
                self.runners.pop(name, None)
                if (
                    root == "asyncio"
                    and package == "asyncio"
                    and root not in self.packages
                ):
                    if isinstance(node, ast.Import):
                        self.runners[name] = "module"
                    elif alias.name == "run":
                        self.runners[name] = "function"
                self.env[name] = _Read(
                    package=root if root in self.packages else "",
                    path=(("import", name),),
                )
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            _require(node.value is not None, "局部变量需要实际赋值")
            v = self._read(node.value)
            for target in (
                node.targets if isinstance(node, ast.Assign) else [node.target]
            ):
                self._assign(target, v)
        else:
            _require(
                isinstance(node, ast.Expr),
                f"第 {node.lineno} 行只允许直接导入、赋值和顺序操作，异步调用用顶层 await，不得自写函数或类",
            )
            self._read(node.value)

    def _assign(self, target, v):
        if isinstance(target, ast.Name):
            self.runners.pop(target.id, None)
            self.env[target.id] = v
        else:
            _require(
                isinstance(target, (ast.Tuple, ast.List)),
                "赋值目标仅允许局部变量，不能直接修改对象属性或观测字段",
            )
            for j, part in enumerate(target.elts):
                self._assign(part, _select(v, "index", j))

    def _read(self, n):
        """Retain identity across aliases, destructuring and simple projections."""
        if isinstance(n, ast.Name):
            _require(n.id in self.env, f"第 {n.lineno} 行的 {n.id} 尚未导入或定义")
            return self.env[n.id]
        if isinstance(n, ast.Await):
            return self._read(n.value)
        if isinstance(n, ast.Attribute):
            return _select(self._read(n.value), "field", n.attr, _point(n))
        if isinstance(n, ast.Subscript):
            origin = self._read(n.value)
            result = self._index(origin, n.slice)
            # Indexing a property used to erase the exact source span of
            # the getter. Require both the direct getter and an earlier public
            # operation on the same receiver before accepting this provenance.
            if (
                self.advanced
                and origin.attribute
                and origin.point
                and not result.via_container
                and result.point == origin.point
            ):
                self.accessors[(result.point, result.path)] = origin.attribute
            return result
        if isinstance(n, (ast.Dict, ast.List, ast.Tuple)):
            if isinstance(n, ast.Dict):
                members = {}
                for key, item in zip(n.keys, n.values):
                    if key is None:
                        incoming = self._read(item).members
                        members.update(
                            incoming if incoming is not None else {_UNKNOWN: _Read()}
                        )
                        continue
                    k = self._literal(key)
                    if type(k) in (str, int):
                        members[k] = self._read(item)
                    else:
                        members[_UNKNOWN] = _Read()
            else:
                items = [self._read(item) for item in n.elts]
                members = {i: item for i, item in enumerate(items)}
                members.update({i - len(items): item for i, item in enumerate(items)})
                if any(isinstance(item, ast.Starred) for item in n.elts):
                    members[_UNKNOWN] = _Read()
            value = self._literal(n)
            return _Read(supplied=value is not _UNKNOWN, literal=value, members=members)
        if isinstance(n, ast.Call):
            if isinstance(n.func, ast.Name) and n.func.id not in self.env:
                name = n.func.id
                _require(
                    name
                    in {
                        "len",
                        "dict",
                        "list",
                        "tuple",
                        "str",
                        "int",
                        "float",
                        "bool",
                        "bytes",
                        "set",
                        "range",
                        "sorted",
                        "frozenset",
                        "bytearray",
                    },
                    f"第 {n.lineno} 行请使用项目公开接口，不要动态调用或拼装判断",
                )
                if name == "len" and len(n.args) == 1 and not n.keywords:
                    return _select(self._read(n.args[0]), "len", None, _point(n))
                if name == "dict":
                    fields = dict(self._read(n.args[0]).members or {}) if n.args else {}
                    for kw in n.keywords:
                        item = self._read(kw.value)
                        if kw.arg:
                            fields[kw.arg] = item
                        else:
                            fields.update(item.members or {})
                    return _Read(members=fields)
                if name in ("list", "tuple"):
                    parts = self._read(n.args[0]).members if n.args else {}
                    if parts is not None:
                        return _Read(members=dict(parts))
                return _Read()
            if (
                len(n.args) == 1
                and not n.keywords
                and isinstance(n.args[0], ast.Call)
                and (
                    isinstance(n.func, ast.Attribute)
                    and n.func.attr == "run"
                    and isinstance(n.func.value, ast.Name)
                    and self.runners.get(n.func.value.id) == "module"
                    or isinstance(n.func, ast.Name)
                    and self.runners.get(n.func.id) == "function"
                )
            ):
                # The journal must show the exact inner call actually entering the project.
                return self._read(n.args[0])
            if (
                isinstance(n.func, ast.Attribute)
                and n.func.attr == "get"
                and len(n.args) == 1
                and not n.keywords
            ):
                container = self._read(n.func.value)
                if container.members is not None:
                    return self._index(container, n.args[0])
                base = _select(container, "field", "get", _point(n.func))
            else:
                base = self._read(n.func)
            if base.package:
                if self.advanced and isinstance(n.func, ast.Attribute):
                    self.methods[_point(n)] = n.func.attr
                    if base.point and len(base.path) == 1:
                        self.actions[_point(n)] = base.point
                    if n.func.attr == "json" and not n.args and not n.keywords:
                        origin = self._read(n.func.value)
                        if origin.point and not origin.path:
                            self.decodes[_point(n)] = origin
                self.arguments[_point(n)] = self._arguments(n)
                if (
                    isinstance(n.func, ast.Attribute)
                    and n.func.attr == "get"
                    and not (
                        self.advanced
                        and len(base.path) == 1
                        and len(n.args) == 1
                        and isinstance(n.args[0], ast.Constant)
                        and type(n.args[0].value) is str
                        and n.args[0].value.startswith("/")
                    )
                    and base.point
                    and n.args
                    and not n.keywords
                ):
                    # A mapping.get with a default can return a fabricated value.
                    _require(
                        len(n.args) == 1,
                        "读取字段请使用索引或无默认值的 get(key)",
                    )
                    field = self._index(base._replace(path=base.path[:-1]), n.args[0])
                    if field.point:
                        return field._replace(attribute=_point(n))
                return _Read(package=base.package, point=_point(n))
        # An independent literal may be used for comparison, but an arbitrary
        # transformation of the left operand is not an independent expectation.
        value = self._literal(n)
        return _Read(supplied=value is not _UNKNOWN, literal=value)

    def _literal(self, node, *, aliases=True):
        if aliases and isinstance(node, ast.Name):
            return self.env.get(node.id, _Read()).literal
        try:
            return ast.literal_eval(node)
        except (ValueError, TypeError):
            return _UNKNOWN

    def _index(self, v, selector):
        key = self._literal(selector, aliases=v.members is not None)
        return _select(v, "index", key) if type(key) in (int, str) else _Read()

    def _arguments(self, call):
        """Collect named inputs, including fields of positional payloads."""
        fields = {}
        pending = []
        for arg in call.keywords:
            value = self._read(arg.value)
            if arg.arg is not None or value.members is None:
                fields.setdefault(arg.arg, []).append(value)
            pending.append(value)
        for arg in call.args:
            pending.append(
                self._read(arg.value if isinstance(arg, ast.Starred) else arg)
            )
        visited = set()
        while pending:
            item = pending.pop()
            if not item.members or id(item.members) in visited:
                continue
            visited.add(id(item.members))
            for key, value in item.members.items():
                if key is _UNKNOWN:
                    fields[None] = [_Read()]
                elif type(key) is str:
                    fields.setdefault(key, []).append(value)
                pending.append(value)
        return fields

    def _reject_echo(self, name, read, expected=_UNKNOWN, field=None):
        # Supplying a field, then checking it against that same value cannot
        # establish a default. Preserve checks of actual data transformations.
        args = self.arguments.get(read.point, {})
        path = read.path + ((("index", field),) if field is not None else ())
        for i, (kind, key) in enumerate(path):
            if kind not in ("field", "index") or type(key) is not str:
                continue
            if key not in args and None not in args:
                continue
            values = args.get(key, ())
            if (
                i + 1 < len(path)
                and path[i + 1][0] in ("field", "index")
                and None not in args
                and all(v.members is not None for v in values)
            ):
                # Checking e.g. response.data.id after sending data={"name":...}
                # relies on the id field, not on the wrapper's name.
                continue
            _require(
                i == len(path) - 1
                and expected is not _UNKNOWN
                and None not in args
                and all(
                    v.literal is not _UNKNOWN and v.literal != expected for v in values
                ),
                f"{name} 的 {key} 在调用时已传入，不能用同名输入回显证明默认行为。请省略该参数或另行读取操作结果",
            )

    def _positive_control(self, check, other):
        left, right = check["left"], other.get("left")
        if (
            right not in self.tallies
            or self.tallies[left][1] != self.tallies[right][1]
            or other.get("op") != "eq"
            or type(other.get("expected")) is not int
            or other["expected"] <= 0
        ):
            return False
        a, b = self.outputs[left], self.outputs[right]
        if a.point == b.point or a.package != b.package:
            return False
        x, y = self.request_sites[a.point], self.request_sites[b.point]
        if ast.dump(x.func) != ast.dump(y.func) or ast.dump(x) == ast.dump(y):
            return False
        if self.actions.get(a.point) != self.actions.get(b.point):
            return False

        # The transport must have identical callback wiring. A positive
        # request wired to a different handler cannot prove a negative one.
        def wiring(node):
            result = []
            for index, arg in [
                *enumerate(node.args),
                *((kw.arg, kw.value) for kw in node.keywords),
            ]:
                if isinstance(arg, ast.Name) and arg.id in self.handlers:
                    result.append((index, arg.id))
            return result

        lhs, rhs = wiring(x), wiring(y)
        if lhs != rhs:
            return False
        if lhs:
            return any(
                self.handlers[name][0] == self.tallies[left][1] for _, name in lhs
            )
        # An indirect registration needs a stable, shared live instance.
        return bool(self.actions.get(a.point))

    def reads(self, checks):
        _require(isinstance(checks, list) and checks, "未声明需核对的读数")
        self.comparisons = checks
        pending_types = set(self.typenames)
        for check in checks:
            _require(isinstance(check, dict), "检查项必须为对象")
            left = check.get("left")
            _require(left in self.outputs, "左侧观测键未在程序末尾返回")
            read = self.outputs[left]
            if left in self.tallies:
                expected = check.get("expected")
                _require(
                    check.get("op") == "eq"
                    and type(expected) is int
                    and expected >= 0
                    and not {"right", "format", "field"}.intersection(check),
                    "回调计数须核对非负整数",
                )
                if expected == 0:
                    _require(
                        any(self._positive_control(check, other) for other in checks),
                        "零次调用需要同一入口、同一回调的正向对照",
                    )
                yield left, read
                continue
            if left in self.flag_reads:
                _require(
                    check["op"] in ("contains", "not_contains")
                    and check.get("expected")
                    in (
                        "Secure",
                        "Partitioned",
                        "HttpOnly",
                        "Max-Age",
                        "Expires",
                        "SameSite",
                        "Path",
                        "Domain",
                    )
                    and not {"field", "format", "right"}.intersection(check),
                    "响应属性只能核对标准属性名是否存在",
                )
            if left in self.vectors:
                expected = check.get("expected")
                parts = self.vectors[left]
                _require(
                    check.get("op") == "eq"
                    and not self.fixture_callbacks
                    and not {"field", "format", "right"}.intersection(check)
                    and type(expected) is list
                    and len(expected) == len(parts),
                    "逐字段组合结果只能按顺序核对完整向量",
                )
                for r, value in zip(parts, expected):
                    self._reject_echo(left, r, value)
                    yield left, r
                continue
            if self.faults:

                def is_error_status(q):
                    result = self.outputs.get(q.get("left"))
                    return (
                        q.get("op") == "eq"
                        and type(q.get("expected")) is int
                        and 400 <= q["expected"] <= 599
                        and result
                        and result.point == read.point
                        and result.path
                        in ((("field", "status"),), (("field", "status_code"),))
                        and not {"right", "format", "field"}.intersection(q)
                    )

                # A header alone cannot establish error handling. Bind the
                # header to a checked status on the same observed response.
                _require(
                    is_error_status(check)
                    or (
                        len(read.path) == 2
                        and read.path[0] == ("field", "headers")
                        and read.path[1][0] == "index"
                        and type(read.path[1][1]) is str
                        and check.get("op") == "eq"
                        and type(check.get("expected")) is str
                        and not {"right", "format", "field"}.intersection(check)
                        and any(is_error_status(q) for q in checks)
                    ),
                    "核对故障回调须直接读取同一响应的错误状态码。附加响应头用 response.headers.get(key)，不能断言回调本身的异常或内容",
                )
            if self.fixture_callbacks and not self.forwarded:
                comparison = check
                if "right" in check and check["right"] in self.fixed:
                    comparison = dict(check)
                    comparison["expected"] = self.fixed[comparison.pop("right")]
                self._transport_result(comparison, read)
            if left in self.typenames:
                name = check.get("expected")
                _require(
                    check.get("op") == "eq"
                    and not {"field", "format", "right"}.intersection(check)
                    and type(name) is str
                    and name.isidentifier()
                    and not name.startswith("_")
                    and not keyword.iskeyword(name),
                    "类型观测只允许与原文中的具体公开类名进行 eq 对照",
                )
                pending_types.discard(left)
            _require(
                read.point and not read.via_container,
                f"{left} 需要来自项目公开调用的返回值、字段或长度，不能是输入或自行计算的结论",
            )
            self._reject_echo(
                left,
                read,
                check.get("expected", _UNKNOWN)
                if check.get("op") == "eq" and left not in self.typenames
                else _UNKNOWN,
                check.get("field"),
            )
            if left in self.identities:
                _require(
                    check["op"] == "eq"
                    and type(check.get("expected")) is bool
                    and "field" not in check,
                    "身份只能与布尔预期核对",
                )
                yield left, self.identities[left]
            yield left, read
            if "right" in check:
                right = check["right"]
                _require(right in self.outputs, "右侧观测键未在程序末尾返回")
                _require(
                    right not in self.typenames, "不能以观测到的类型名代替独立依据"
                )
                other = self.outputs[right]
                _require(
                    _identity(read, check) != _identity(other),
                    "左右值引用同一读数，请独立读取或对照输入",
                )
                _require(
                    (other.point or other.supplied) and not other.via_container,
                    f"{right} 需要独立读数或原始输入，不能由左侧值计算",
                )
                if other.point:
                    self._reject_echo(right, other)
                    yield right, other
        _require(not pending_types, "每个类型观测必须明确核对具体公开类名")


def _events(obs, code):
    _require(
        isinstance(obs, dict)
        and "error" not in obs
        and obs.get("channel") == "value"
        and obs.get("structural") is False
        and type(obs.get("source_modules")) is int
        and obs["source_modules"] > 0
        and isinstance(obs.get("value"), dict),
        "没有目标程序的完整业务读数",
    )
    journal = obs.get("journal")
    _require(
        isinstance(journal, dict) and journal.get("complete") is True,
        "缺少完整的逐步调用记录",
    )
    events = journal.get("events")
    _require(
        type(events) is list
        and type(journal.get("count")) is int
        and len(events) == journal["count"],
        "调用记录数量不符",
    )
    calls = {}
    hasher = hashlib.sha256()
    size = code.count("\n") + 1
    for i, event in enumerate(events, 1):
        _require(
            isinstance(event, dict)
            and type(event.get("seq")) is int
            and event["seq"] == i,
            "调用顺序不连续",
        )
        _require(
            type(event.get("line")) is int and 1 <= event["line"] <= size,
            "调用位置错误",
        )
        _require(
            event.get("kind")
            in (
                "call",
                "via",
                "construct",
                "print",
                "decode",
                "handoff",
                "fault",
                "flags",
                "callback",
                "count",
            ),
            "存在未等待的操作或未知事件",
        )
        if event["kind"] == "via":
            source = event.get("source")
            _require(type(source) is int and 0 < source < i, "内部调用缺少入口")
            parent = events[source - 1]
            _require(
                parent.get("kind") == "call"
                and (parent.get("direct") or parent.get("dispatch"))
                and type(event.get("function")) is str
                and all(event.get(k) == parent.get(k) for k in
                        ("line","column","end_line","end_column")),
                "内部调用与入口不符",
            )
        if event["kind"] == "call":
            _require(
                type(event.get("function")) is str
                and type(event.get("direct")) is bool,
                "项目调用缺少原始入口",
            )
            calls[event["function"]] = event["line"]
        hasher.update(
            json.dumps(
                event,
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
                allow_nan=False,
            ).encode()
            + b"\n"
        )
    _require(hasher.hexdigest() == journal.get("sha256"), "逐步调用记录的摘要不符")
    _require(
        obs.get("calls") == [{"function": k, "caller": v} for k, v in calls.items()],
        "调用摘要与实际步骤不符",
    )
    return events


def _match(event, point, w):
    if not point or event["line"] != point[0]:
        return False
    if event.get("column", -1) < 0:
        return w.sites[point[0]] == 1
    return (
        tuple(event[k] for k in ("line", "column", "end_line", "end_column")) == point
    )


def _supports(w, read, events, *, delegated=False):
    for i, event in enumerate(events):
        if (
            event["kind"] == "decode"
            and read.point in w.decodes
            and _match(event, read.point, w)
        ):
            origin = w.decodes[read.point]
            if event.get("source") == list(origin.point) and _supports(
                w, origin, events[:i], delegated=True
            ):
                return True
        if event["kind"] != "call":
            continue
        if event.get("direct") is not True and not (
            (
                delegated
                or w.advanced
                and any(
                    marker.get("kind") == "handoff"
                    and type(marker.get("source")) is int
                    and marker["source"] == event["seq"]
                    and _match(marker, read.point, w)
                    for marker in events[i + 1 :]
                )
            )
            and event.get("dispatch")
            and event["dispatch"] == w.methods.get(read.point)
            and _match(event, read.point, w)
        ):
            continue
        file, number, name = event["function"].split(":", 2)
        parts = file.split("/")
        if not number.isdigit() or not name or any(p in ("", ".", "..") for p in parts):
            continue
        if not file.endswith((".py", ".so", ".pyd", ".pyc")) or (
            read.package not in parts[:-1] and parts[-1].split(".")[0] != read.package
        ):
            continue
        if name.split(".")[-1] in _CONSTRUCTORS:
            continue
        getter = w.accessors.get((read.point, read.path))
        if getter and _match(event, getter, w) and parts[-1].endswith(".py"):
            for action in events[:i]:
                if action.get("kind") != "call" or not action.get("direct"):
                    continue
                for callsite, receiver in w.actions.items():
                    if (
                        receiver == read.point
                        and _match(action, callsite, w)
                        and action["function"].split(":")[0] == file
                        and action["function"].split(":")[-1].split(".")[:-1]
                        == name.split(".")[:-1]
                        and action["function"].split(".")[-1] == w.methods.get(callsite)
                    ):
                        return True
        if _match(event, read.point, w) or (
            read.attribute
            and event.get("column", -1) >= 0
            and _match(event, read.attribute, w)
        ):
            return True
    return False


def _confirm_tallies(w, checks, events, values):
    records = [e for e in events if e["kind"] == "count"]
    hits = [e for e in events if e["kind"] == "callback"]
    _require(len(records) == len(w.tallies), "回调计数缺少现场记录")
    for hit in hits:
        source = hit.get("source")
        _require(
            type(source) is int
            and 0 < source < hit["seq"]
            and events[source - 1]["kind"] == "call"
            and any(line == hit["line"] for _, line in w.tallies.values()),
            "回调缺少可追溯的调用来源",
        )
    for key, (site, line) in w.tallies.items():
        markers = [e for e in records if _match(e, site, w)]
        _require(len(markers) == 1, "回调读数位置不唯一")
        marker = markers[0]
        source = marker.get("source")
        read = w.outputs[key]
        _require(
            type(source) is int
            and 0 < source < marker["seq"]
            and marker.get("definition") == line,
            "回调与调用顺序不符",
        )
        call = events[source - 1]
        _require(
            call["kind"] == "call"
            and _match(call, read.point, w)
            and (
                call.get("direct") is True
                or (
                    call.get("dispatch")
                    and call.get("dispatch") == w.methods.get(read.point)
                    and any(
                        e["kind"] == "handoff"
                        and e.get("source") == source
                        and _match(e, read.point, w)
                        for e in events[source : marker["seq"] - 1]
                    )
                )
            )
            and _supports(w, read, events[: marker["seq"] - 1]),
            "回调读数缺少对应项目操作",
        )
        matching = [h for h in hits if h["source"] == source and h["line"] == line]
        _require(
            type(marker.get("total")) is int
            and type(values[key]) is int
            and len(matching) == marker["total"] == values[key]
            and all(h["seq"] < marker["seq"] for h in matching),
            "回调计数与真实执行顺序不一致",
        )
    for check in checks:
        if check["left"] in w.tallies and check.get("expected") == 0:
            _require(
                any(
                    w._positive_control(check, other) and values[other["left"]] > 0
                    for other in checks
                ),
                "正向对照未实际触发该回调，无法判断零次调用",
            )


def _review(
    program,
    checks,
    packages,
    obs=None,
    *,
    dynamic=False,
    delegated=False,
    inputs=(),
    public_type=False,
    advanced=False,
):
    try:
        w = _Program(
            program, packages, inputs, public_type=public_type, advanced=advanced, delegated=delegated
        )
        reads = list(w.reads(checks))
        if dynamic:
            events = _events(obs, program)
            _require(obs["value"].keys() == w.outputs.keys(), "返回字段与计划不一致")
            _confirm_tallies(w, checks, events, obs["value"])
            projections = [event for event in events if event["kind"] == "flags"]
            _require(len(projections) == len(w.flag_reads), "缺少响应属性的现场读数")
            for key, site in w.flag_reads.items():
                read = w.outputs[key]
                matching = [e for e in projections if _match(e, site, w)]
                flags = obs["value"][key]
                _require(
                    len(matching) == 1
                    and matching[0].get("source") == list(read.point)
                    and type(flags) is list
                    and all(
                        type(v) is str
                        and v
                        in (
                            "Secure",
                            "Partitioned",
                            "HttpOnly",
                            "Max-Age",
                            "Expires",
                            "SameSite",
                            "Path",
                            "Domain",
                        )
                        for v in flags
                    )
                    and sorted(set(flags)) == flags == matching[0].get("names")
                    and _supports(
                        w, read, events[: matching[0]["seq"] - 1], delegated=True
                    ),
                    "响应属性与实际调用不一致",
                )
            faults = [event for event in events if event["kind"] == "fault"]
            _require(bool(faults) == bool(w.faults), "故障回调与实际观测不符")
            for name, read in reads:
                if w.forwarded:
                    value = obs["value"][name]
                    payload = hashlib.sha256(json.dumps(value,ensure_ascii=False,allow_nan=False).encode()).hexdigest()
                    # A coincidental equal value in another request cannot attest
                    # to this request. Require a direct entry and parent dispatch.
                    _require(any(
                        signal.get("site")==list(site)
                        and signal.get("sha256")==payload
                        and type(signal.get("source")) is int
                        and 0 < signal["source"] < e["seq"] <= signal["after"] <= len(events)
                        and events[signal["source"]-1]["kind"]=="call"
                        and _match(events[signal["source"]-1], read.point, w)
                        and e["kind"]=="call" and e.get("direct") is True
                        and _match(e,point,w)
                        and e["function"].split(":")[-1].split(".")[-1]==method
                        and any(p.removesuffix(".py") in w.packages for p in e["function"].split(":")[0].split("/"))
                        and (not w.fixture_callbacks or (
                            # Another callback may be declared without ever
                            # running for this response. Require positive entry
                            # evidence and rule out a co-executed fixture.
                            any(entry.get("line")==line and entry.get("source")==signal["source"]
                                and signal["source"]<=entry.get("after",-1)<e["seq"]
                                for entry in obs.get("callback_entries",[]))
                            and not any(entry.get("line") in w.fixture_callbacks.values()
                                and entry.get("source")==signal["source"]
                                for entry in obs.get("callback_entries",[]))
                            and str(value).casefold() not in w.callback_inputs))
                        for point,method,site,line in w.forwarded
                        for signal in obs.get("forwarded",[])
                        for e in events
                    ), "缺少同一次操作中项目方法、回调实值与最终读数的一致证据")
                if w.faults:
                    # Require each fault to come from the exact project call
                    # that produced the response. An unrelated 500 cannot pass.
                    for point, kind in w.faults.items():
                        _require(
                            any(
                                _match(e, point, w)
                                and e.get("error") == kind
                                and type(e.get("source")) is int
                                and 0 < e["source"] < e["seq"]
                                and events[e["source"] - 1]["kind"] == "call"
                                and (
                                    events[e["source"] - 1].get("direct") is True
                                    or events[e["source"] - 1].get("dispatch")
                                    and events[e["source"] - 1].get("dispatch")
                                    == w.methods.get(read.point)
                                    and any(
                                        h["kind"] == "handoff"
                                        and h.get("source") == e["source"]
                                        and h["seq"] > e["seq"]
                                        and _match(h, read.point, w)
                                        for h in events
                                    )
                                )
                                and _match(events[e["source"] - 1], read.point, w)
                                for e in faults
                            ),
                            "缺少对应项目调用实际触发故障回调的记录",
                        )
                if name in w.guards:
                    _require(
                        obs["value"][name] is not None,
                        "保护条件下没有实际读数，不能将缺失视作通过",
                    )
                if name in w.identities:
                    _require(type(obs["value"][name]) is bool, "缺少对象身份观测")
                if name in w.typenames:
                    value = obs["value"][name]
                    _require(
                        type(value) is str and value.isidentifier(),
                        "执行记录缺少有效类型名",
                    )
                    _require(
                        not any(
                            e["kind"] == "construct" and _match(e, read.point, w)
                            for e in events
                        ),
                        "构造对象不能证明项目操作的返回类型",
                    )
                for change in w.mutations.get(read.point, ()):
                    _require(
                        _supports(w, change, events),
                        f"{name} 的原始读数被非项目方法修改，需要重新读取",
                    )
                _require(
                    _supports(w, read, events),
                    f"{name} 缺少对应项目实际调用，请读取业务操作结果，不能只构造对象或检查配置",
                )
        return []
    except (
        SyntaxError,
        ValueError,
        TypeError,
        AttributeError,
        KeyError,
        IndexError,
        RecursionError,
        OverflowError,
    ) as exc:
        return [
            str(exc)
            if type(exc) is ValueError
            else "程序或执行记录格式无效，无法核对来源"
        ]


def inspect_program(
    program, checks, packages, inputs=(), *, public_type=False, advanced=False
):
    """Static preflight. An empty list does not mean that an action ran."""
    return _review(
        program,
        checks,
        packages,
        inputs=inputs,
        public_type=public_type,
        advanced=advanced,
    )


def witness(
    program, checks, packages, obs, inputs=(), *, public_type=False, advanced=False
):
    """Recheck static bindings and corroborate the action sites in a guest journal."""
    return _review(
        program,
        checks,
        packages,
        obs,
        dynamic=True,
        inputs=inputs,
        public_type=public_type,
        advanced=advanced,
    )
