"""Controls for certification of the wrong subject, output or excerpt."""

from yanzhen.acceptanything import harness_proof as proof
from yanzhen.acceptanything import harness_scope as scope
from yanzhen.acceptanything import source_blocks as blocks


def test_physical_lines_are_not_separate_requirements():
    text = [
        "## AccountView",
        "",
        "A request to an account",
        "without a registered method returns 405.",
        "The `Allow` header must include `HEAD`.",
        "",
        "```python",
        'f("value")',
        "```",
    ]
    rows = blocks.index("a.md", text)
    assert rows[3] == rows[4] == rows[5] == (3, 5)
    assert 8 not in rows
    assert blocks.expand("a.md", 4, text, rows, set(), str, "abc")[
        "quote"
    ] == "\n".join(text[2:5])
    assert blocks.expand("a.md", 4, text, rows, {("a.md", 5)}, str, "abc") is None


def test_rst_and_list_boundaries():
    rst = [
        "Input",
        "=====",
        "",
        "An empty request",
        "returns an empty response.",
        "",
        "- first",
        "  line",
        "- second",
    ]
    assert blocks.index("spec.rst", rst)[4] == (4, 5)
    assert blocks.index("spec.rst", rst)[7] == (7, 8)
    assert blocks.index("a.md", ["- a", "  wrapped", "- b"])[1] == (1, 2)


def test_same_code_different_subject_and_unchecked_result():
    quote = "For `ReceiptHandler`, an unsupported method returns HTTP 405. The `Allow` header must include `HEAD`."
    row = {"quote": quote, "subject": "ReceiptHandler"}
    obs = {"calls": [{"function": "pkg/routing.py:3:Route.handle"}]}
    checks = [
        {"left": "code", "op": "eq", "expected": 405, "line": 1},
        {"left": "allow", "op": "contains", "expected": "GET", "line": 1},
    ]
    assert len(scope.objections([row], checks, obs)) >= 2
    obs["calls"].append({"function": "pkg/handler.py:42:ReceiptHandler.dispatch"})
    assert scope.objections([row], checks, obs)
    checks.append({"left": "allow", "op": "contains", "expected": "HEAD", "line": 1})
    assert not scope.objections([row], checks, obs)
    assert scope.objections(
        [row],
        checks,
        {"calls": [{"function": "pkg/handler.py:1:ReceiptHandler.__init__"}]},
    )
    assert scope.objections(
        [row],
        checks,
        {"calls": [{"function": "pkg/handler.py:1:OtherReceiptHandler.dispatch"}]},
    )
    assert scope.objections([row], [dict(x, op="ne") for x in checks], obs)


def test_recover_unread_goals_without_duplicate_execution():
    page = {
        "id": "p",
        "scope_version": 1,
        "sources": [
            {"quote": "Returns text."},
            {"quote": "When omitted the response returns 312."},
            {"quote": "## Notes"},
        ],
    }
    task = {
        "id": "t",
        "focus": "",
        "target": None,
        "attempts": [],
        "turns": [
            {
                "action": "plan",
                "purpose": "decomposition",
                "status": "returned",
                "answer": '{"primary":{"line":1,"goal":"Check text."},"also":[]}',
            }
        ],
    }
    found = proof.related_goals(task, page, set(), set(), version=6)
    assert len(found) == 1 and found[0]["target"] == 2
    task["turns"][0]["answer"] = (
        '{"primary":null,"also":[],"excluded":[{"line":1,"reason":"not operational"},{"line":2,"reason":"not a priority candidate"}]}'
    )
    assert [
        x["target"] for x in proof.related_goals(task, page, set(), set(), version=6)
    ] == [2]


def test_left_label_cannot_swap_actual_witness():
    sources = [
        {"quote": "The request returns 415. The `Accept` header must include `JSON`."}
    ]
    checks = [
        {"line": 1, "left": "ok", "op": "eq", "expected": 415},
        {"line": 1, "left": "extra", "op": "contains", "expected": "JSON"},
    ]
    good = "r=send()\n{'ok':r.status_code,'extra':r.headers.get('accept')}"
    assert not scope.objections(sources, checks, {}, good)
    assert (
        len(
            scope.objections(
                sources,
                checks,
                {},
                good.replace("status_code", "length").replace("'accept'", "'server'"),
            )
        )
        == 2
    )


def test_same_paragraph_has_followup_after_initial_execution():
    p = {
        "id": "p",
        "sources": [
            {
                "path": "guide.md",
                "line": 2,
                "end": 3,
                "quote": "Insert a row. Reload the list after saving.",
            }
        ],
        "scope_version": 1,
    }
    t = {
        "packet": "p",
        "id": "t",
        "turns": [
            {
                "action": "plan",
                "purpose": "decomposition",
                "status": "returned",
                "answer": '{"primary":{"line":1,"goal":"insert a row"}}',
            },
            {
                "action": "plan",
                "status": "returned",
                "answer": '{"also":[{"line":1,"goal":"reload the list"},{"line":1,"goal":"Insert a row."}]}',
            },
        ],
        "attempts": [],
        "verdict": "pass",
    }
    tasks = proof.related_goals(t, p, {1}, set(), version=6)
    assert [x["focus"] for x in tasks] == ["reload the list"]
    child = dict(tasks[0], packet="p", turns=[], attempts=[], verdict="blocked")
    register = proof.source_register({"packets": [p], "tasks": [t, child]})
    assert register["counts"] == {"blocked": 1}
    assert len(register["entries"][0]["tasks"]) == 2


def test_oversized_material_has_no_global_truncation():
    refs = [({"quote": "Evidence" * 300, "line": i}, [i]) for i in range(333)]
    out = list(scope.windows(refs))
    assert len(out) > 10 and [row for page in out for row in page] == refs


def test_passive_method_makes_real_framework_dispatch_reachable():
    from yanzhen.acceptanything import harness_witness as witness

    code = """from example import Reply, Client, BaseView
class View(BaseView):
    async def get(self, request):
        return Reply("synthetic")
client=Client(View)
answer=client.put('/')
{'s':answer.status_code,'h':answer.headers.get('Allow')}"""
    checks = [
        {"left": "s", "op": "eq", "expected": 405, "line": 1},
        {"left": "h", "op": "contains", "expected": "HEAD", "line": 1},
    ]
    assert not witness.inspect_program(code, checks, ["example"], advanced=True)
    for old, new in [
        ('Reply("synthetic")', 'Reply("synthetic",status_code=405)'),
        ('Reply("synthetic")', "Reply(self.value)"),
        ('Reply("synthetic")', "Reply(request.url.upper())"),
        ("get(self, request)", "get(self, request: int)"),
        ("get(self, request)", "get(self, request=None)"),
        ("get(self, request)", "__call__(self, request)"),
        ("answer.status_code", "answer.text"),
    ]:
        assert witness.inspect_program(
            code.replace(old, new), checks, ["example"], advanced=True
        ), new


def test_subject_must_participate_in_the_actual_observation():
    import json
    from hashlib import sha256

    from yanzhen.acceptanything.harness_witness import _events

    program = "first=api.setup()\nsecond=api.fetch()\n{'response':second.status_code}"
    checks = [{"line": 1, "left": "response", "op": "eq", "expected": 405}]
    request = [{"subject": "MainView", "quote": "The request returns 405."}]
    call = {
        "kind": "call",
        "function": "x.py:3:Client.fetch",
        "seq": 1,
        "line": 2,
        "end_line": 2,
        "column": 7,
        "end_column": 18,
        "direct": True,
    }
    via = dict(call, kind="via", function="x.py:8:MainView.dispatch", source=1, seq=2)
    del via["direct"]
    events = [call, via]
    obs = {
        "channel": "value",
        "structural": False,
        "source_modules": 1,
        "value": {"response": 405},
        "calls": [{"caller": 2, "function": call["function"]}],
        "journal": {
            "events": events,
            "count": 2,
            "complete": True,
            "sha256": sha256(
                b"".join(
                    (
                        json.dumps(e, sort_keys=True, separators=(",", ":")) + "\n"
                    ).encode()
                    for e in events
                )
            ).hexdigest(),
        },
    }
    assert _events(obs, program)
    assert not scope.objections(request, checks, obs, program)
    assert scope.objections(
        request, checks, obs, program.replace("second.status", "first.status")
    )
    assert scope.objections(request, checks, {"calls": [{"result": via}]}, program)
    assert scope.objections(
        request, checks, {"journal": {"events": [dict(via, kind="print")]}}, program
    )


def test_http_code_avoids_quantity_or_denied_alternatives():
    for text in [
        "Returns 200 records.",
        "The server returns 405 items.",
        "A request returns 200 rows.",
        "A request never returns HTTP 404.",
        "A method may return 302 or 307.",
    ]:
        assert not list(scope.obligations(text))
    assert list(scope.obligations("A method returns HTTP 405.")) == [("status", "405")]


def test_trigger_negation_does_not_erase_output_requirements():
    quote = (
        'The HTTP service will respond with "422 Value not accepted" for '
        "requests that do not provide a version. Unless a fallback is set, "
        "the value is required, so `Version` appears in the `Required` header."
    )
    assert list(scope.obligations(quote)) == [
        ("status", "422"),
        ("Required", "Version"),
    ]
    for text in (
        "The HTTP receiver does not return 200.",
        "The request returns 417 unless explicitly permitted.",
        "The `Vary` header must not include `Host`.",
    ):
        assert not list(scope.obligations(text))


def test_review_can_request_missing_condition_even_after_execution():
    import json

    source = {
        "quote": "When no method is available the response returns HTTP 405. The `Allow` header includes `GET`."
    }
    request = {"line": 1, "goal": "method response"}
    p = {"id": "p", "sources": [source], "scope_version": 1}
    turn = {
        "action": "plan",
        "purpose": "decomposition",
        "status": "returned",
        "answer": json.dumps({"primary": request}),
    }
    review = {
        "action": "review",
        "status": "returned",
        "answer": json.dumps({"next_line": 1, "next": "Verify the response header"}),
    }
    spec = {
        "program": "r=read()\n{'s':r.status_code}",
        "checks": [{"line": 1, "left": "s", "op": "eq", "expected": 405}],
        "sources": [source],
    }
    t = {
        "packet": "p",
        "id": "case",
        "turns": [turn, review],
        "attempts": [{"spec": spec, "observed": {}}],
        "review": {"action": "review"},
    }
    used = {1}
    issued = set()
    children = proof.related_goals(t, p, used, issued, version=6)
    assert [v["focus"] for v in children] == ["Verify the response header"]
    assert not proof.related_goals(t, p, used, issued, version=6)


def test_setup_only_diagnostic_respects_bound_projection():
    spec = dict(
        program="from example import Reply as R\nreply=R('url')\n{'s':reply.status_code}",
        checks=[dict(left="s", op="eq", expected=302, line=1)],
        sources=[dict(quote="A request returns HTTP 302.", section="Reply")],
    )
    assert scope.setup_only_results(spec) == ["Reply"]
    for program in [
        "from example import Reply as R\nreply=R('url')\nres=client.fetch(reply)\n{'s':res.status_code}",
        "from example import lookup as R\nreply=R('url')\n{'s':reply.status_code}",
    ]:
        assert not scope.setup_only_results(dict(spec, program=program))
    assert not scope.setup_only_results(
        dict(spec, sources=[dict(section="Reply", quote="Use this class.")])
    )


def test_passive_method_counts_require_dispatch_and_positive_control():
    from yanzhen.acceptanything import harness_witness as witness

    code = """from example import Reply, Client, BaseView
class View(BaseView):
    def get(self, request):
        return Reply("synthetic")
client=Client(View)
out=client.open("HEAD")
{'hit':callback_count(out,View.get)}"""
    rule = dict(left="hit", op="eq", expected=1, line=1)
    assert not witness.inspect_program(code, [rule], ["example"], advanced=True)
    assert witness.inspect_program(
        code, [dict(rule, expected=0)], ["example"], advanced=True
    )
    for spoof in (
        code.replace("View.get", "View.unrelated"),
        code.replace('Reply("synthetic")', "Reply(request.path.upper())"),
        code.replace("out=client", "View=BaseView\nout=client"),
    ):
        assert witness.inspect_program(spoof, [rule], ["example"], advanced=True)
    assert scope._sites(code)["hit"][:2] == (6, 4)


def test_dispatch_guidance_has_no_project_answers():
    for text in [
        "When a message arrives, the receiver invokes the hook.",
        "An event handler serves both kinds of notifications.",
        "回调由处理器触发",
    ]:
        hint = scope.dispatch_evidence(text)
        assert "callback_count" in hint["projection"]
        assert "expected" not in hint and not any(
            k in str(hint) for k in ("405", "307", "HEAD")
        )
    assert scope.dispatch_evidence("An HTTP request returns 200.") is None
    assert scope.dispatch_evidence("A hook is a callable.") is None


def test_missing_fixture_method_is_not_a_withdrawal_of_basis():
    code = """from sample import Inbox, Event, Sender
class Observer(Inbox):
    def receive(self, request):
        return Event("fixture")
sender=Sender(Observer)
out=sender.send("NOTIFY")
{'count':callback_count(out,Observer.receive)}"""
    row = dict(
        section="Inbox",
        quote="A `receive` handler also serves events unless the object defines its own `notify` method.",
    )
    rule = dict(left="count", op="eq", expected=1, line=1)
    spec = dict(
        program=code, protocol=6, condition_version=1, checks=[rule], sources=[row]
    )
    text = "子类未定义 notify 方法，已验证默认行为。"

    def missing(text, **overrides):
        return proof.withdrawn_basis(
            dict(spec=dict(spec, **overrides)), dict(reason=text)
        )

    assert not missing(text)
    assert missing(text, condition_version=None)
    assert missing(text, sources=[dict(row, quote="One handler may be used.")])
    assert missing(text, sources=[dict(row, section="Other")])
    assert missing(text, program=code.replace('send("NOTIFY")', 'send("OPEN")'))
    assert missing(
        text,
        program=code.replace(
            "class Observer(Inbox):",
            'class Observer(Inbox):\n    def notify(self, request): return Event("other")',
        ),
    )
    assert missing(
        text, program=code.replace("callback_count(out,Observer.receive)", "out.status")
    )
    assert missing(text, checks=[dict(rule, expected=0)])
    for reason in (
        "文档未定义 notify 方法。",
        "子类未定义 fetch 方法，默认行为成立。",
        "文档中的子类未定义 notify 方法。",
        text + "没有明确证据。",
        text + "原文未说明执行效果。",
    ):
        assert missing(reason)
