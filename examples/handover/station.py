"""A self-contained two-party handover station, served only on an ephemeral loopback port.

Uses the platform's two sample identities and per-executor isolation header.
The platform, independent specification, action catalog and test plan are never imported here.
"""

import contextlib
import datetime as dt
import html
import json
import re
import secrets
import sqlite3
from pathlib import Path

from aiohttp import web

# One fixed fault: acknowledge receipt but roll back its storage transaction.
VARIANTS = {"a": "rollback", "b": "commit"}

STYLES = """
*{box-sizing:border-box}body{margin:0;background:#f3f5f8;color:#19273d;font:17px/1.6 -apple-system,BlinkMacSystemFont,'PingFang SC',sans-serif}
header{display:flex;justify-content:space-between;align-items:center;height:80px;background:white;border-bottom:1px solid #d9dee8;padding:0 8%;font-weight:600}
header b{border-radius:8px;background:#2754b9;color:#fff;margin-right:15px;padding:7px 11px}
main{max-width:800px;margin:65px auto}section{background:#fff;border:1px solid #d9dee8;border-radius:16px;padding:36px 42px}
small,dt,footer{color:#526481}h1{margin:8px 0 35px;font-size:32px}h2{margin:5px 0 22px}
dl{display:grid;grid-template-columns:150px auto;gap:18px 0;padding:25px 0;margin:0;border-top:1px solid #e2e7f0}
dd{margin:0}button,input{font:inherit;border-radius:8px;padding:10px 20px;border:1px solid #bfcce2}
button{background:#2556ba;border-color:#2556ba;color:#fff;cursor:pointer}input{display:block;width:100%;margin:10px 0 20px}
[role=status]{font-weight:600;color:#16785c;margin-top:14px}footer{font-size:14px;margin-top:18px}
#state{font-weight:600;color:#2556ba}code{font:16px ui-monospace,monospace}
"""


def page(role, content):
    header = {"alice": "发件人", "bob": "收件人", None: "访客"}[role]
    return web.Response(
        content_type="text/html",
        text=f"""<!doctype html>
    <html lang="zh-CN"><head><meta charset="UTF-8"><title>展务中心 · 交接</title>
    <link rel="icon" href="data:,"><style>{STYLES}</style></head><body>
    <header><span><b>展</b>展务中心</span><span>{header}</span></header>
    <main><small>场馆运营　/　物料交接</small><h1>交接单</h1><section>{content}</section>
    <footer>隔离参考站 · 合成数据</footer></main></body></html>""",
    )


def make_site(root: Path, actors):
    db = sqlite3.connect(root / "station.sqlite3", isolation_level=None)
    db.row_factory = sqlite3.Row
    db.execute("""CREATE TABLE tickets(
        build TEXT NOT NULL, lane TEXT NOT NULL, id TEXT NOT NULL,
        title TEXT NOT NULL, status TEXT NOT NULL, revision INTEGER NOT NULL,
        PRIMARY KEY(build,lane,id)
    )""")
    log = root / "station.jsonl"

    def receipt(req, result, **data):
        entry = dict(
            at=dt.datetime.now(dt.UTC).isoformat(),
            method=req.method,
            path=req.path,
            actor=req["role"],
            lane=req["lane"],
            status=result.status,
            **data,
        )
        with log.open("a", encoding="utf-8") as fp:
            fp.write(json.dumps(entry, ensure_ascii=False) + "\n")
        result.headers["Cache-Control"] = "no-store"
        return result

    @web.middleware
    async def scope(request, handler):
        request["role"] = actors.get(request.headers.get("X-Test-Actor"))
        lane = request.headers.get("X-Verify-Sandbox", "")
        if not re.fullmatch("[0-9a-f]{32}", lane):
            raise web.HTTPBadRequest()
        request["lane"] = lane
        build = request.match_info.get("build")
        if build not in VARIANTS:
            raise web.HTTPNotFound()
        request["scope"] = build, lane
        if not request["role"] and request.path != f"/{build}/":
            raise web.HTTPForbidden()
        db.execute(
            "INSERT OR IGNORE INTO tickets VALUES (?,?,'control','场地核对单','待签收',1)", request["scope"]
        )
        return await handler(request)

    def load(req, ref):
        row = db.execute(
            "SELECT id,title,status,revision FROM tickets WHERE build=? AND lane=? AND id=?",
            (*req["scope"], ref),
        ).fetchone()
        if row is None:
            raise web.HTTPNotFound()
        return dict(row)

    async def landing(req):
        return receipt(req, page(req["role"], "请选择交接任务"))

    async def start(req):
        if req["role"] != "alice":
            raise web.HTTPForbidden()
        return receipt(
            req,
            page(
                req["role"],
                """
            <h2>新增交接</h2>
            <form action="submit" method="post" autocomplete="off">
            <label>标题<input name="title" required maxlength="64"></label>
            <button type="submit">提交交接单</button></form>""",
            ),
        )

    async def submit(req):
        if req["role"] != "alice":
            raise web.HTTPForbidden()
        title = str((await req.post()).get("title", "")).strip()
        if not 1 <= len(title) <= 64:
            raise web.HTTPBadRequest()
        ref = secrets.token_hex(6)
        db.execute("INSERT INTO tickets VALUES (?,?,?,?,'待签收',1)", (*req["scope"], ref, title))
        response = web.Response(status=303, headers={"Location": "tickets/" + ref})
        return receipt(req, response, after=load(req, ref), transaction="commit")

    async def detail(req):
        role = req["role"]
        ticket = load(req, req.match_info["ref"])
        form = ""
        if role == "bob" and ticket["status"] == "待签收" and ticket["id"] != "control":
            form = """
            <form action="../receive" method="post">
              <input type="hidden" name="id" value="__TICKET_REF__">
              <button type="submit">确认签收</button>
            </form>
            <output role="status" data-testid="ack"></output>
            <script>
            const form=document.forms[0]
            form.addEventListener("submit",async event=>{
              event.preventDefault()
              const r=await fetch(form.action,{method:"POST",body:new URLSearchParams(new FormData(form))})
              if(!r.ok) return
              const saved=await r.json()
              document.querySelector("#state").textContent=saved.status
              document.querySelector("#revision").textContent=String(saved.revision)
              document.querySelector("output").textContent="签收成功"
              form.remove()
            })
            </script>""".replace("__TICKET_REF__", ticket["id"])
        result = page(
            role,
            f"""
            <h2 data-testid="title">{html.escape(ticket["title"])}</h2>
            <dl><dt>交接编号</dt><dd><code>{ticket["id"]}</code></dd>
            <dt>签收状态</dt><dd data-testid="state" id="state">{ticket["status"]}</dd>
            <dt>修订号</dt><dd id="revision">{ticket["revision"]}</dd></dl>{form}""",
        )
        return receipt(req, result, observed=ticket)

    async def api(req):
        ticket = load(req, req.match_info["ref"])
        body = {**ticket, "viewer": {"alice": "发件人", "bob": "收件人"}[req["role"]]}
        return receipt(req, web.json_response(body), observed=body)

    async def receive(req):
        if req["role"] != "bob":
            raise web.HTTPForbidden()
        ref = str((await req.post()).get("id", ""))
        if not re.fullmatch("[a-f0-9]{12}", ref):
            raise web.HTTPBadRequest()
        before = load(req, ref)
        if before["status"] != "待签收":
            raise web.HTTPConflict()
        tx = VARIANTS[req.match_info["build"]]
        db.execute("BEGIN")
        try:
            db.execute(
                "UPDATE tickets SET status='已签收',revision=revision+1 WHERE build=? AND lane=? AND id=?",
                (*req["scope"], ref),
            )
            reply = load(req, ref)
            if tx == "rollback":
                db.rollback()
            else:
                db.commit()
        except BaseException:
            db.rollback()
            raise
        # Both variants expose the same in-transaction success response.
        return receipt(
            req, web.json_response(reply), before=before, reply=reply, after=load(req, ref), transaction=tx
        )

    app = web.Application(middlewares=[scope])
    for path, fn in [("", landing), ("new", start), ("tickets/{ref}", detail), ("api/tickets/{ref}", api)]:
        app.router.add_get("/{build}/" + path, fn)
    app.router.add_post("/{build}/submit", submit)
    app.router.add_post("/{build}/receive", receive)
    return app, db


@contextlib.asynccontextmanager
async def serve(root, actors):
    app, db = make_site(root, actors)
    runner = web.AppRunner(app, access_log=None, handle_signals=False)
    try:
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        yield f"http://127.0.0.1:{runner.addresses[0][1]}"
    finally:
        await runner.cleanup()
        db.close()
