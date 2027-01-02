"""Repository tools for the native DeepAgent. All project code stays in offline guests."""

from __future__ import annotations

import ast
import hashlib
import inspect
import json
import re
from pathlib import Path

from ..verifyagent.schema import digest
from ..verifyagent.security import Redactor
from ..verifyagent.source_runner import docker
from .discovery import SECRET, citation
from .formats import require
from .harness_goals import scratch_inputs


def _readout_sites(tree):
    """Static slice from output fields through local aliases, never through a project call.

    Shared verbatim with the guest. Sites use AST byte offsets. Only literals in
    the submitted program are considered; mapping contents are never inspected.
    """

    def point(node):
        return (node.lineno, node.col_offset, node.end_lineno, node.end_col_offset)

    body = tree.body
    if (
        not body
        or not isinstance(body[-1], ast.Expr)
        or not isinstance(body[-1].value, ast.Dict)
    ):
        return {}, {}
    assignments = {}
    builtin_len = True
    for i, stmt in enumerate(body[:-1]):
        if isinstance(stmt, (ast.Import, ast.ImportFrom)):
            for alias in stmt.names:
                binding = alias.asname or alias.name.split(".")[0]
                if binding in ("len", "*"):
                    builtin_len = False
                assignments.setdefault(binding, []).append((i, None))
        if isinstance(stmt, (ast.Assign, ast.AnnAssign)):
            targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
            bindings = [(target, stmt.value, ()) for target in reversed(targets)]
            while bindings:
                target, value, path = bindings.pop()
                if isinstance(target, ast.Name):
                    assignments.setdefault(target.id, []).append((i, (value, path)))
                    if target.id == "len":
                        builtin_len = False
                elif isinstance(target, (ast.Tuple, ast.List)):
                    bindings.extend(
                        (part, value, (*path, index))
                        for index, part in reversed(list(enumerate(target.elts)))
                    )

    outputs = {}
    dependent = {}
    final = body[-1].value
    for key, expr in zip(final.keys, final.values):
        if not isinstance(key, ast.Constant) or type(key.value) is not str:
            continue
        stack = [(expr, len(body), (), ())]
        seen = set()
        while stack:
            node, limit, path, later = stack.pop()
            visit = (id(node), limit, path, later)
            if visit in seen:
                continue
            seen.add(visit)
            if isinstance(node, ast.Name):
                for index, bound in reversed(assignments.get(node.id, ())):
                    if index < limit:
                        if bound is not None:
                            assigned, selection = bound
                            stack.append((assigned, index, selection + path, later))
                        break
            elif isinstance(node, ast.Await):
                stack.append((node.value, limit, path, later))
            elif isinstance(node, ast.Attribute):
                stack.append((node.value, limit, (), later + (point(node),)))
            elif isinstance(node, ast.Subscript):
                idx = node.slice
                selection = (
                    (idx.value, *path)
                    if isinstance(idx, ast.Constant) and type(idx.value) in (int, str)
                    else ()
                )
                stack.append((node.value, limit, selection, later + (point(node),)))
            elif isinstance(node, ast.Call):
                if (
                    isinstance(node.func, ast.Attribute)
                    and node.func.attr == "get"
                    and not node.keywords
                    and len(node.args) == 1
                    and isinstance(node.args[0], ast.Constant)
                    and type(node.args[0].value) is str
                ):
                    site = point(node)
                    outputs.setdefault(site, {})[key.value] = None
                    dependent.setdefault(site, set()).update(later)
                    stack.append(
                        (
                            node.func.value,
                            limit,
                            (node.args[0].value, *path),
                            later + (point(node.func),),
                        )
                    )
                elif (
                    isinstance(node.func, ast.Name)
                    and node.func.id == "len"
                    and len(node.args) == 1
                    and not node.keywords
                    and builtin_len
                ):
                    stack.append((node.args[0], limit, (), later + (point(node),)))
            elif isinstance(node, (ast.Dict, ast.List, ast.Tuple)):
                if isinstance(node, ast.Dict):
                    children = {
                        k.value: v
                        for k, v in zip(node.keys, node.values)
                        if isinstance(k, ast.Constant) and type(k.value) in (str, int)
                    }
                else:
                    children = dict(enumerate(node.elts))
                if path:
                    if path[0] in children:
                        stack.append((children[path[0]], limit, path[1:], later))
                else:
                    stack.extend((v, limit, (), later) for v in children.values())
    return outputs, dependent


# Run against the checked-out code, not the platform's installed packages.
# A guest observation is a lead. No guest response can approve a release.
DRIVER = r"""
import ast,contextlib,io,json,sys,pathlib,types,os,asyncio,inspect,hashlib,weakref,dis
sys.path[:0] = ['/tmp/project', '/tmp/project/src', '/opt/vendor']
# Runtime logs, relative output and caches must not touch the checkout.
if len(sys.argv)>4 and sys.argv[4]:
    import importlib.util
    generated=json.loads(sys.argv[4])
    assert hashlib.sha256(generated["text"].encode()).hexdigest()==generated["sha256"]
    class VersionLoader:
        def find_spec(self,fullname,path=None,target=None):
            if fullname==generated["module"]:
                return importlib.util.spec_from_loader(fullname,self)
        def create_module(self,spec):return None
        def exec_module(self,module):
            exec(compile(generated["text"],"<wheel-version>","exec"),module.__dict__)
    sys.meta_path.insert(0,VersionLoader())
os.mkdir('/tmp/work')
os.chdir('/tmp/work')
code=sys.argv[1]
mode=sys.argv[2] if len(sys.argv)>2 else "value"
native=mode=="native-journey"
journey=native or mode in ("journey","loop-journey")
forwarded=[]
callback_log=[]
def callback_site(line):
    parent=active_calls.get(project_call.get())
    if parent and len(callback_log)<80:
        callback_log.append(dict(line=line,source=parent[0],after=journal.count))
def capture(value,*point):
    # Bind actual primitive callback payloads to their dynamic caller. Do not
    # call repr, cast an unknown object, or change the value returned to it.
    if type(value) in (bool,int,float,str) and len(forwarded)<80:
        parent=active_calls.get(project_call.get())
        if parent:
            try:
                raw=json.dumps(value,ensure_ascii=False,allow_nan=False).encode()
                forwarded.append(dict(site=list(point),source=parent[0],after=journal.count,
                                     sha256=hashlib.sha256(raw).hexdigest()))
            except (ValueError,OverflowError,UnicodeError):pass
    return value
__READOUT_SITES__
__SCRATCH_INPUTS__
if journey:
    for name,content in scratch_inputs(ast.parse(code)).items():
        dest=pathlib.Path(name)
        if content is None:
            dest.mkdir(parents=True,exist_ok=True)
        else:
            dest.parent.mkdir(parents=True,exist_ok=True)
            with dest.open("x",encoding="utf-8") as f:f.write(content)
read_sites={}
continuations={}
dict_calls=set()
missing_readouts=[]
present_readouts=[]
def receiver(obj,*point):
    # Preserve the original attribute lookup, including descriptors, subclass
    # overrides, __getattr__ and the exact frame of the project's own method.
    if type(obj) is dict:dict_calls.add(point)
    else:dict_calls.discard(point)
    return obj
def watch_lookup(bound,point):
    def read(key):
        absent=object()
        result=bound(key,absent)
        rows=missing_readouts if result is absent else present_readouts
        line,column,end_line,end_column=point
        for output in read_sites[point]:
            rows.append(dict(output=output,line=line,column=column,end_line=end_line,end_column=end_column))
        # Never expose the sentinel to project code, even in nested reads.
        return None if result is absent else result
    return read
class Journal:
    # Auxiliary evidence shares the guest's bounded output pipe. Hash every
    # entry even if the materialized event list no longer fits. Only the
    # actual, complete business readout is eligible for a comparison.
    def __init__(self):
        self.events=[]
        self.count=0
        self.remaining=30000
        self.hash=hashlib.sha256()
        self.complete=True
    def add(self,kind,point,**fields):
        self.count+=1
        line,column,end_line,end_column=point
        e=dict(seq=self.count,kind=kind,line=line,column=column,end_line=end_line,end_column=end_column,**fields)
        b=json.dumps(e,sort_keys=True,ensure_ascii=False,separators=(",",":")).encode("utf-8",errors="backslashreplace")+b"\n"
        self.hash.update(b)
        self.remaining-=len(b)
        if self.remaining>=0:self.events.append(e)
        else:self.complete=False
        if fields.get("exact") is False:self.complete=False
    def output(self):
        return dict(events=self.events,count=self.count,complete=self.complete,sha256=self.hash.hexdigest())
journal=Journal()
positions={}
def location(frame):
    co=frame.f_code
    if hasattr(co,"co_positions") and frame.f_lasti>=0:
        if co not in positions:positions[co]=tuple(co.co_positions())
        rows=positions[co]
        if frame.f_lasti//2<len(rows):
            a,b,c,d=rows[frame.f_lasti//2]
            if None not in (a,b,c,d):return (a,c,b,d)
    return (frame.f_lineno,-1,frame.f_lineno,-1)
class PrintEvent:
    # Forward writes, never re-stringify an argument. This handles generators
    # and user objects whose __str__ changes state or raises an exception.
    def __init__(self,dest):
        self.dest=dest
        self.text=[]
        self.hash=hashlib.sha256()
        self.size=0
    def write(self,v):
        b=v.encode("utf-8",errors="backslashreplace")
        self.hash.update(b)
        self.size+=len(b)
        if self.size<=8192:self.text.append(v)
        if self.dest is not None:self.dest.write(v)
        return len(v)
    def flush(self):pass
    def finish(self,point):
        meta=dict(bytes=self.size,sha256=self.hash.hexdigest(),final=self.dest is not None,exact=self.size<=8192)
        if meta["exact"]:meta["text"]="".join(self.text)
        journal.add("print",point,**meta)
class Display:
    # Only an explicit print in the submitted program counts. Library logging
    # and output during initialization never become acceptance criteria.
    def __init__(self):
        self.active=False
        import hashlib
        self.hash=hashlib.sha256()
        self.size=0
        self.head=""
        self.tail=""
        self.dynamic=False
    def write(self,v):
        b=v.encode("utf-8",errors="backslashreplace")
        self.hash.update(b)
        self.size+=len(b)
        if len(self.head)<4096:self.head+=v[:4096-len(self.head)]
        self.tail=(self.tail+v[-480:])[-480:]
        return len(v)
    def flush(self):pass
    def summary(self):
        return dict(bytes=self.size,sha256=self.hash.hexdigest(),head=self.head[:480],tail=self.tail)
    def capture(self,*args,**kw):
        caller=sys._getframe(1)
        if kw.get("file") is None and caller.f_code.co_filename=="<probe>":
            if self.active:self.dynamic |= caller.f_lineno in dynamic
            writer=PrintEvent(self if self.active else None)
            print(*args,**dict(kw,file=writer))
            writer.finish(location(caller))
        else:print(*args,**kw)
display=Display()
scope={'__name__':'__main__','print':display.capture}
constructors={}
# Match inherited entry points to actual dispatch on the same instance.
# Never call a property or inspect a user-provided descriptor.
delegations={}
forward_frames={}
forward_results={}
dispatched=set()
returned_responses={}
reused_responses=set()
def witness(fn,line,column,end_line,end_column):
    # A C-backed validator may never enter a Python frame in the project.
    # Only record the actual class at the call site. Never infer its type by name.
    if journey and (line,column,end_line,end_column) in dict_calls:
        return watch_lookup(fn,(line,column,end_line,end_column))
    if journey and type(fn) is types.MethodType:
        instance=fn.__self__
        point=(line,column,end_line,end_column)
        if fn.__func__.__name__=="json" and returned_responses.get(id(instance),lambda:None)() is instance:
            try:
                fields=object.__getattribute__(instance,"__dict__")
                bodies=[fields[k] for k in ("_content","content","body") if type(fields.get(k)) in (bytes,str)]
                if len(bodies)==1:
                    decoded=json.loads(bodies[0])
                    def read_json(*args,**kwargs):
                        result=fn(*args,**kwargs)
                        if not args and not kwargs:
                            try:
                                if json.dumps(result,sort_keys=True,allow_nan=False)==json.dumps(decoded,sort_keys=True,allow_nan=False):
                                    journal.add("decode",point,source=response_points[id(instance)])
                            except (TypeError,ValueError,KeyError,RecursionError):
                                pass
                        return result
                    return read_json
            except (AttributeError,TypeError,KeyError,ValueError,RecursionError):
                pass
        if not fn.__func__.__code__.co_filename.startswith("/tmp/project/"):
            delegations[point]=(id(instance),fn.__func__.__code__)
    if isinstance(fn,type):
        module=sys.modules.get(fn.__module__)
        origin=vars(module).get('__file__') if isinstance(module,types.ModuleType) else None
        if isinstance(origin,str) and origin.startswith('/tmp/project/'):
            path=pathlib.Path(origin).resolve()
            if path.is_relative_to('/tmp/project'):
                def construct(*a,**kw):
                    value=fn(*a,**kw)
                    if type(value) is fn:
                        filename=str(path.relative_to('/tmp/project'))
                        constructors[(filename,fn.__qualname__)]=line
                        journal.add("construct",(line,column,end_line,end_column),function=filename+":"+fn.__qualname__,direct=True)
                    return value
                return construct
    return fn
pending={}
missed=[]
response_points={}
last_result=None
def returned(v,*point):
    global last_result
    if journey:
        # The call has already returned here. Never retain its result or
        # inspect user-defined awaitability hooks on a second pass.
        last_result=None
        delegations.pop(point,None)
        same=forward_results.pop(point,None)
        if same and v is not None and same[1]() is v:
            journal.add("handoff",point,source=same[0])
        if point in dispatched:
            dispatched.discard(point)
            try:
                if returned_responses.get(id(v),lambda:None)() is v:
                    reused_responses.add(id(v))
                else:
                    reused_responses.discard(id(v))
                returned_responses[id(v)]=weakref.ref(v)
                response_points[id(v)]=list(point)
            except TypeError:
                # Builtin containers have no weakref. Only for a requested
                # tally retain the actual result until this isolated run exits.
                if monitored_handlers and type(v) in (dict,list,tuple):
                    returned_responses[id(v)]=(lambda value=v:value)
                    response_points[id(v)]=list(point)
        if journal.events and event_point(journal.events[-1])==point:
            for builtin in (list,dict,tuple,set,frozenset,str,bytes,int,bool,float,type(None)):
                if type(v) is builtin:
                    last_result=(point,journal.count,builtin.__name__)
                    break
    # A Python coroutine never enters its frame until something awaits or
    # schedules it. Weak references avoid extending its lifetime.
    if inspect.iscoroutine(v) and v.cr_frame is not None and inspect.getcoroutinestate(v)==inspect.CORO_CREATED:
        fid=id(v.cr_frame)
        prev=pending.get(fid)
        if prev and prev[0]() is not v:missed.append(prev[1])
        if not prev or prev[0]() is not v:pending[fid]=(weakref.ref(v),point)
    return v
def response_flags(response):
    # Only a single observed response can be projected. The header value,
    # name, private attributes and argument strings never enter this event.
    if id(response) in reused_responses or returned_responses.get(id(response),lambda:None)() is not response:
        raise ValueError("需要本次调用的真实响应")
    headers=response.headers
    if hasattr(headers,"get_list"):
        rows=headers.get_list("set-cookie")
    elif hasattr(headers,"getall"):
        rows=headers.getall("set-cookie", [])
    elif hasattr(headers,"getlist"):
        rows=headers.getlist("set-cookie")
    elif type(headers) is dict:
        rows=[v for k,v in headers.items() if type(k) is str and k.lower()=="set-cookie"]
    else:
        raise ValueError("无法核实独立响应头")
    if type(rows) not in (list,tuple) or len(rows)!=1 or type(rows[0]) is not str:
        raise ValueError("需要一条独立的响应头记录")
    import re
    value=rows[0]
    if (not value.isascii() or not value.isprintable() or
        re.search(r", *[^;,= ]+ *=",value)):
        raise ValueError("合并或无效的响应头")
    first,*attrs=value.split(";")
    if not re.fullmatch(r"[!#$%&'*+.^_`|~0-9a-zA-Z-]+=[^,; ]*", first.strip()):
        raise ValueError("无效的响应头")
    names={"secure":"Secure","partitioned":"Partitioned","httponly":"HttpOnly",
           "max-age":"Max-Age","expires":"Expires","samesite":"SameSite","path":"Path","domain":"Domain"}
    flags=[]
    for field in attrs:
        key,sep,operand=field.strip().partition("=")
        key=key.lower().strip()
        if key not in names:continue
        if (names[key] in flags or
            (bool(sep) == (key in ("secure","httponly","partitioned"))) or
            (sep and not operand.strip())):
            raise ValueError("重复或无效属性")
        flags.append(names[key])
    flags.sort()
    point=location(sys._getframe(1))
    journal.add("flags",point,source=response_points[id(response)],names=flags.copy())
    return flags
import contextvars
project_call=contextvars.ContextVar("observed_project_call",default=None)
active_calls={}
active_frames={}
monitored_handlers={}
handler_lines={}
response_handlers=set()
def callback_count(response,handler):
    if (id(response) in reused_responses or
        returned_responses.get(id(response),lambda:None)() is not response or
        type(handler) is not types.FunctionType or handler.__code__.co_filename!="<probe>" or
        not journal.complete):
        raise ValueError("需要可区分的真实响应、原始回调及完整观测")
    site=response_points[id(response)]
    calls=[e for e in journal.events if e["kind"]=="call" and
        (e.get("direct") or e.get("dispatch")) and list(event_point(e))==site]
    if len(calls)!=1:raise ValueError("调用位置不唯一")
    source=calls[0]["seq"]
    line=handler_lines.get(handler.__code__.co_firstlineno,handler.__code__.co_firstlineno)
    activations=[e for e in journal.events if e["kind"]=="callback" and e["line"]==line]
    if any(not e["source"] for e in activations):
        raise ValueError("回调未绑定到实际操作，无法证明调用次数")
    n=sum(e["source"]==source for e in activations)
    journal.add("count",location(sys._getframe(1)),source=source,definition=line,total=n)
    return n

def fault_input(error, *point):
    # Inspect the live stack at the raise statement. Never call the handler a
    # second time or serialize its arguments. Only mark project-driven calls.
    if type(error) in (RuntimeError,ValueError,PermissionError,TimeoutError):
        cursor=sys._getframe(1).f_back
        project=False
        while cursor is not None:
            filename=cursor.f_code.co_filename
            if filename=="<probe>":break
            if filename.startswith("/tmp/project/"):project=True
            cursor=cursor.f_back
        # A copied context may cross an asynchronous dispatch boundary.
        # Only accept the exact still-live outer call, never the latest
        # global request, an unrelated worker or an expired context.
        token=project_call.get()
        link=active_calls.get(token)
        if project and link is not None:
            journal.add("fault",point,error=type(error).__name__,source=link[0])
    return error
def entered_callback(line):
    # Executed at function entry, including where an executor already had a
    # worker thread before profiling started. Resuming an await is not entry.
    parent=sys._getframe(1).f_back
    while parent and parent.f_code.co_filename!="<probe>" and not parent.f_code.co_filename.startswith("/tmp/project/"):
        parent=parent.f_back
    link=active_calls.get(project_call.get()) if parent and parent.f_code.co_filename.startswith("/tmp/project/") else None
    # Dispatch to a worker may leave no Python project frames. Only bind
    # a passive method when the live context and a traced dispatch agree.
    if not link and parent is None and line in response_handlers:
        worker=active_calls.get(project_call.get())
        if worker and any(e["kind"]=="via" and e.get("source")==worker[0] for e in journal.events):
            link=worker
    journal.add("callback",(line,0,line,0),source=link[0] if link else None)

class Bind(ast.NodeTransformer):
    def visit_FunctionDef(self,node):
        self.generic_visit(node)
        if journey and monitored_handlers.get(node.lineno)==node.name:
            record=ast.Expr(value=ast.Call(func=ast.Name(id="__yz_entered__",ctx=ast.Load()),args=[ast.Constant(node.lineno)],keywords=[]))
            node.body.insert(0,ast.copy_location(record,node))
        if native:
            record=ast.Expr(value=ast.Call(func=ast.Name(id="__yz_callback_site__",ctx=ast.Load()),args=[ast.Constant(node.lineno)],keywords=[]))
            # Preserve the function docstring and the original source locations.
            first=node.body[0]
            doc=isinstance(first,ast.Expr) and isinstance(first.value,ast.Constant) and isinstance(first.value.value,str)
            node.body.insert(1 if doc else 0,ast.copy_location(record,node))
        return node
    visit_AsyncFunctionDef=visit_FunctionDef
    def visit_Raise(self,node):
        self.generic_visit(node)
        if journey and node.exc is not None and node.cause is None:
            args=[node.exc]+[ast.Constant(i) for i in point_of(node)]
            node.exc=ast.copy_location(ast.Call(func=ast.Name(id="__yz_fault__",ctx=ast.Load()),args=args,keywords=[]),node.exc)
        return node
    def visit_Call(self,node):
        self.generic_visit(node)
        if native and isinstance(node.func,(ast.Name,ast.Attribute)):
            for i,arg in enumerate(node.args):
                if isinstance(arg,(ast.Attribute,ast.Subscript,ast.Call)):
                    wrapper=ast.Call(func=ast.Name(id="__yz_capture__",ctx=ast.Load()),
                        args=[arg,*[ast.Constant(v) for v in point_of(arg)]],keywords=[])
                    node.args[i]=ast.copy_location(wrapper,arg)
        def point():
            return [ast.Constant(i) for i in (node.lineno,node.col_offset,node.end_lineno,node.end_col_offset)]
        if journey and point_of(node) in read_sites:
            r=node.func.value
            node.func.value=ast.copy_location(ast.Call(func=ast.Name(id="__yz_receiver__",ctx=ast.Load()),args=[r,*point()],keywords=[]),r)
        if isinstance(node.func,(ast.Name,ast.Attribute)):
            node.func=ast.copy_location(ast.Call(func=ast.Name(id="__yz_call__",ctx=ast.Load()),args=[node.func,*point()],keywords=[]),node.func)
        node=ast.copy_location(ast.Call(func=ast.Name(id="__yz_result__",ctx=ast.Load()),args=[node,*point()],keywords=[]),node)
        return node
if native:
    scope["__yz_capture__"]=capture
    scope["__yz_callback_site__"]=callback_site
scope["__yz_call__"]=witness
scope["__yz_fault__"]=fault_input
if journey:
    scope["response_flags"]=response_flags
    scope["callback_count"]=callback_count
    scope["__yz_entered__"]=entered_callback
scope["__yz_result__"]=returned
class Sink(io.TextIOBase):
    def write(self,v):
        return len(v)
edges={}
observed_methods=set()
imported_types=set()
def trace(frame,event,arg):
    if event=="return" and active_calls:
        link=active_calls.pop(active_frames.pop(id(frame),None),None)
        if link is not None:
            project_call.reset(link[1])
    if event=="return" and forward_frames:
        link=forward_frames.pop(id(frame),None)
        if link and arg is not None:
            try:forward_results[link[0]]=(link[1],weakref.ref(arg))
            except TypeError:pass
    if event!="call":return
    co=frame.f_code
    fn=co.co_filename
    bound=pending.pop(id(frame),None) if pending else None
    if bound and bound[0]() is None:
        missed.append(bound[1])
        bound=None
    if not fn.startswith("/tmp/project/") or co.co_name.startswith("<"):return
    name=fn[len("/tmp/project/"):]+":"+str(co.co_firstlineno)+":"+getattr(co,"co_qualname",co.co_name)
    if bound:
        point=bound[1]
        edges[name]=point[0]
        journal.add("call",point,function=name,direct=True)
        return
    # CPython profiles resumptions too. Record a coroutine entry only once.
    if co.co_flags & (inspect.CO_COROUTINE|inspect.CO_GENERATOR|inspect.CO_ASYNC_GENERATOR):
        offset=frame.f_lasti
        if offset>=0 and dis.opname[co.co_code[offset]]=="RESUME" and co.co_code[offset+1]&3:return
    # A public client may enter a separate component through a worker thread.
    # Keep its first real method entry per originating operation. Context copied
    # after an operation has finished cannot establish this relationship.
    if journey and imported_types and active_calls and not co.co_name.startswith("_"):
        owner=getattr(co,"co_qualname","").split(".")[:-1]
        link=active_calls.get(project_call.get())
        if link and link[0]<=len(journal.events) and any(cls in imported_types for cls in owner):
            parent=journal.events[link[0]-1]
            key=(link[0],name)
            if key not in observed_methods and journal.complete:
                observed_methods.add(key)
                journal.add("via",event_point(parent),source=link[0],function=name)
    cursor=frame.f_back
    while cursor is not None:
        prev=cursor.f_code.co_filename
        if prev=="<probe>":
            point=location(cursor)
            edges[name]=cursor.f_lineno
            extra={}
            delegation=delegations.get(point)
            if delegation and frame.f_back and delegation[1] is frame.f_back.f_code and frame.f_back.f_back is cursor and co.co_argcount:
                target=frame.f_locals.get(co.co_varnames[0])
                if target is not None and id(target)==delegation[0] and not co.co_name.startswith("_"):
                    extra["dispatch"]=delegation[1].co_name
            if extra:forward_frames[id(frame)]=(point,journal.count+1)
            if extra or cursor is frame.f_back:
                dispatched.add(point)
            journal.add("call",point,function=name,**extra,direct=cursor is frame.f_back or (
                co.co_name=="__init__" and cursor is frame.f_back.f_back
                and frame.f_back.f_code.co_filename=="<string>" and frame.f_back.f_code.co_qualname=="witness.<locals>.construct"))
            if journey and (extra or cursor is frame.f_back) and not co.co_name.startswith("_"):
                token=object()
                active_frames[id(frame)]=token
                active_calls[token]=(journal.count,project_call.set(token))
            return
        if prev.startswith("/tmp/project/") or "importlib" in prev:return
        cursor=cursor.f_back
def trace_result():
    # Keep the entry points, not imported modules or arbitrary local variables.
    return [{"function":k,"caller":v} for k,v in edges.items()]
# Diagnostics are collected after an exception, with the profiler disabled.
# They must never execute a second operation, property, iterator or serializer.
def point_of(node):
    return (node.lineno,node.col_offset,node.end_lineno,node.end_col_offset)
def event_point(e):
    return (e["line"],e["column"],e["end_line"],e["end_column"])
def error_point(tb):
    co=tb.tb_frame.f_code
    if tb.tb_lasti<0 or not hasattr(co,"co_positions"):return None
    a,b,c,d=tuple(co.co_positions())[tb.tb_lasti//2]
    if None not in (a,b,c,d):return (a,c,b,d)
def public(key):
    return (type(key) is str and len(key)<=64 and key.isidentifier() and not key.startswith("_")
        and not any(x in key.lower().replace("_","") for x in
            ("password","secret","token","cookie","authorization","apikey","credential","privatekey")))
def fields_from(path,declared):
    path=path.resolve()
    if path in declared:return True
    if not path.is_relative_to("/tmp/project") or not path.is_file() or path.suffix!=".py":return False
    names=set()
    for v in ast.walk(ast.parse(path.read_bytes())):
        if isinstance(v,ast.Dict):
            names.update(k.value for k in v.keys if isinstance(k,ast.Constant) and public(k.value))
        if isinstance(v,ast.keyword):names.add(v.arg)
        if isinstance(v,ast.Attribute) and isinstance(v.ctx,ast.Store):names.add(v.attr)
        if isinstance(v,ast.AnnAssign) and isinstance(v.target,ast.Name):names.add(v.target.id)
    declared[path]=names
    return True
def schema(value,declared,budget,depth=0):
    budget[0]-=1
    cls=type(value)
    for typ,label in ((bool,"bool"),(str,"str"),(int,"int"),(float,"float"),(bytes,"bytes")):
        if cls is typ:return {"kind":label}
    # Never include lengths, indexes, literal values or user-provided class names.
    if cls is list or cls is tuple:
        out={"kind":"list" if cls is list else "tuple"}
        if depth<4 and budget[0]>0 and value:
            out["items"]=schema(value[0],declared,budget,depth+1)
        return out
    out={"kind":"mapping" if cls is dict else "object"}
    if depth>=4:return out
    fields={}
    def collect(items):
        for key,child in items:
            if budget[0]<=0:break
            # Dynamic keys may themselves be user data. Require a declaration
            # from the project before including any identifier in a hint.
            if public(key) and any(key in names for names in declared.values()) and key not in fields:
                fields[key]=schema(child,declared,budget,depth+1)
    if cls is dict:
        collect(dict.items(value))
    elif cls is not type(None):
        project_class=False
        for base in type.__dict__["__mro__"].__get__(cls):
            if base is object:continue
            ns=type.__dict__["__dict__"].__get__(base)
            label=ns.get("__module__")
            if type(label) is not str:continue
            module=sys.modules.get(label)
            if type(module) is not types.ModuleType:continue
            filename=vars(module).get("__file__")
            if type(filename) is not str or not filename.endswith(".py"):continue
            local=fields_from(pathlib.Path(filename),declared)
            if base is cls:project_class=local
            # Framework bases can provide storage for a project data class.
            # Never inspect declarations or run descriptors of the framework.
            if not local and not project_class:continue
            slot=ns.get("__dict__")
            if (type(slot) is types.GetSetDescriptorType and slot.__objclass__ is base
                    and slot.__name__=="__dict__"):
                attrs=slot.__get__(value,cls)
                if type(attrs) is dict:collect(dict.items(attrs))
            if not local:continue
            for key,member in ns.items():
                if budget[0]<=0:break
                if (type(member) is types.MemberDescriptorType and member.__objclass__ is base
                    and public(key) and member.__name__==key and any(key in names for names in declared.values())):
                    try:child=member.__get__(value,cls)
                    except AttributeError:continue
                    collect(((key,child),))
    if fields:out["fields"]=fields
    return out
def unwrap(node):
    return node.value if isinstance(node,ast.Await) else node
def unbound_attribute(err,obj,field):
    if type(err) is not AttributeError or err.obj is not obj or err.name!=field:return False
    # A descriptor can raise AttributeError from its implementation. Its
    # existence is disqualifying; do not call it to try the lookup again.
    for base in type.__dict__["__mro__"].__get__(type(obj)):
        if field in type.__dict__["__dict__"].__get__(base):return False
    return True
def read_hint(body,point,err,lookup_frame):
    final=body[-1]
    if not isinstance(final,ast.Expr) or not isinstance(final.value,ast.Dict):return
    for key,value in zip(final.value.keys,final.value.values):
        if not isinstance(key,ast.Constant) or not public(key.value):continue
        for node in ast.walk(value):
            if not isinstance(node,(ast.Attribute,ast.Subscript)) or point_of(node)!=point:continue
            obj=node.value
            while isinstance(obj,(ast.Attribute,ast.Subscript)):obj=obj.value
            if not isinstance(obj,ast.Name) or not public(obj.id) or obj.id not in scope:return
            extra={}
            field=None
            if isinstance(node,ast.Attribute) and node.attr=="get":
                # The failing instruction must be the attribute lookup. An
                # error inside an existing get implementation is unrelated.
                if (not isinstance(value,ast.Call) or value.func is not node
                    or node.value is not obj or value.keywords or len(value.args)!=1
                    or not isinstance(value.args[0],ast.Constant) or not public(value.args[0].value)
                    or not unbound_attribute(err,scope[obj.id],"get")):return
                field=value.args[0].value
                extra["missing_get"]=field
            elif isinstance(node,ast.Attribute) and node.value is obj and type(err) is AttributeError:
                if not public(node.attr) or not unbound_attribute(err,scope[obj.id],node.attr):return
                field=node.attr
            elif lookup_frame:return
            # Use the last unambiguous direct binding of the failed readout.
            # Do not enumerate the namespace or inspect unrelated inputs.
            for stmt in reversed(body[:-1]):
                if not any(isinstance(v,ast.Name) and v.id==obj.id and isinstance(v.ctx,(ast.Store,ast.Del)) for v in ast.walk(stmt)):continue
                if not isinstance(stmt,(ast.Assign,ast.AnnAssign)):return
                targets=stmt.targets if isinstance(stmt,ast.Assign) else [stmt.target]
                if len(targets)!=1 or not isinstance(targets[0],ast.Name) or targets[0].id!=obj.id:return
                call=unwrap(stmt.value)
                if not isinstance(call,ast.Call):return
                event=next((e for e in reversed(journal.events) if e.get("direct") and
                    e["kind"] in ("call","construct") and event_point(e)==point_of(call)),None)
                if not event:return
                path=pathlib.Path("/tmp/project",event["function"].split(":")[0]).resolve()
                declared={}
                if not fields_from(path,declared):return
                # A known field from the submitted expression may be a dynamic
                # key inside a result wrapper. Never send the other dynamic keys.
                if field:declared[path].add(field)
                shape=schema(scope[obj.id],declared,[48])
                if shape.get("fields") or shape.get("items"):
                    return dict(output=key.value,root=obj.id,line=point[0],column=point[1],shape=shape,**extra)
                return
def direct_rejection(body,tb,err):
    # Require the final standalone operation. For declarative input models,
    # preserve every project frame back to the explicit raise.
    if len(body)<2 or not isinstance(body[-1],ast.Expr) or not isinstance(body[-1].value,ast.Dict):return
    if not isinstance(body[-2],(ast.Expr,ast.Assign,ast.AnnAssign)):return
    if any(not isinstance(stmt,(ast.Import,ast.ImportFrom,ast.Assign,ast.AnnAssign,ast.Expr,ast.ClassDef)) for stmt in body[:-2]):return
    value=body[-2].value
    call=unwrap(value)
    if not isinstance(call,ast.Call) or not isinstance(call.func,(ast.Name,ast.Attribute)):return
    if error_point(tb) not in (point_of(value),point_of(call)):return
    leaf=tb.tb_next
    if leaf is None or not journal.events:return
    wrapped=leaf.tb_frame.f_code.co_filename=="<string>" and leaf.tb_frame.f_code.co_qualname=="witness.<locals>.construct"
    if wrapped:leaf=leaf.tb_next
    if leaf is None:return
    co=leaf.tb_frame.f_code
    origin=leaf
    propagation=[]
    while origin.tb_next is not None:
        if not any(isinstance(stmt,ast.ClassDef) for stmt in body[:-2]):return
        origin=origin.tb_next
        child=origin.tb_frame.f_code
        local=pathlib.Path(child.co_filename).resolve()
        label=child.co_qualname
        if not (local.is_relative_to("/tmp/project") and local.is_file() and all(x.isidentifier() for x in label.split("."))):return
        propagation.append(dict(file=str(local.relative_to("/tmp/project")),function=label,line=origin.tb_lineno))
    if origin.tb_lasti<0 or dis.opname[origin.tb_frame.f_code.co_code[origin.tb_lasti]]!="RAISE_VARARGS":return
    context=BaseException.__context__.__get__(err)
    if BaseException.__cause__.__get__(err) is not None:return
    # The driver's own compile fallback wraps top-level await in SyntaxError.
    if context is not None and context is not loop_syntax:return
    cls=type(err)
    if type(cls) is not type:return
    kind=cls.__name__
    if cls is not ValueError:
        if kind in vars(sys.modules["builtins"]) or not kind.endswith("Error") or not public(kind) or not issubclass(cls,Exception):return
        if any(b.__module__=="builtins" and b not in (Exception,ValueError,BaseException,object) for b in cls.__mro__):return
        origin=sys.modules.get(cls.__module__)
        if type(origin) is not types.ModuleType:return
        filename=vars(origin).get("__file__")
        if type(filename) is not str or not pathlib.Path(filename).resolve().is_relative_to("/tmp/project"):return
    fn=call.func.id if isinstance(call.func,ast.Name) else call.func.attr
    binding=call.func
    while isinstance(binding,ast.Attribute):
        if not public(binding.attr):return
        binding=binding.value
    if not isinstance(binding,ast.Name) or not public(binding.id):return
    if not public(fn):return
    name=getattr(co,"co_qualname",fn)
    if wrapped:
        if name!=fn+".__init__" or co.co_name!="__init__":return
    elif co.co_name!=fn or not all(public(v) for v in name.split(".")):return
    file=pathlib.Path(co.co_filename).resolve()
    if not file.is_relative_to("/tmp/project") or not file.is_file():return
    rel=str(file.relative_to("/tmp/project"))
    event=journal.events[-1]
    if (event["kind"]!="call" or event.get("direct") is not True or event_point(event)!=point_of(call)
        or event["function"]!=rel+":"+str(co.co_firstlineno)+":"+name):return
    return dict(type=kind,line=call.lineno,column=call.col_offset,end_line=call.end_lineno,
        end_column=call.end_col_offset,seq=event["seq"],file=rel,function=name,
        definition=co.co_firstlineno,raised=leaf.tb_lineno,prior_complete=True,**(dict(propagation=propagation,origin_line=propagation[-1]["line"]) if propagation else {}))
def await_failure(tb):
    if tb.tb_next is not None or tb.tb_lasti<0 or not last_result:return
    co=tb.tb_frame.f_code
    if dis.opname[co.co_code[tb.tb_lasti]]!="GET_AWAITABLE":return
    point,seq,kind=last_result
    if seq!=journal.count or not journal.events:return
    event=journal.events[-1]
    if event["kind"]!="call" or event.get("direct") is not True or event_point(event)!=point:return
    hit=error_point(tb)
    sites=[n for n in ast.walk(ast.parse(code)) if isinstance(n,ast.Await)
        and point_of(n)==hit and isinstance(n.value,ast.Call) and point_of(n.value)==point]
    if len(sites)!=1:return
    line,column,end_line,end_column=point
    return dict(seq=seq,line=line,column=column,end_line=end_line,end_column=end_column,
        returned_type=kind,program_sha256=hashlib.sha256(code.encode()).hexdigest(),
        journal_sha256=journal.hash.hexdigest())
def diagnostics(err):
    if pending or missed or not journal.complete:return {}
    body=ast.parse(code).body
    tb=BaseException.__traceback__.__get__(err)
    while tb and tb.tb_frame.f_code.co_filename!="<probe>":tb=tb.tb_next
    if tb is None or tb.tb_frame.f_globals is not scope:return {}
    if type(err) is TypeError:
        evidence=await_failure(tb)
        if evidence:return {"await_error":evidence}
        # A Python binding error happens before entry. Accept a late one
        # only if the exact direct class descriptor and traceback agree.
        if not tb.tb_next and journal.events:
            position=error_point(tb)
            for n in ast.walk(ast.parse(code)):
                if not (isinstance(n,ast.Call) and point_of(n)==position and
                    isinstance(n.func,ast.Attribute) and isinstance(n.func.value,ast.Name)):continue
                owner=tb.tb_frame.f_globals.get(n.func.value.id)
                if type(owner) is not type:break
                func=vars(owner).get(n.func.attr)
                if type(func) is not types.FunctionType or not func.__code__.co_filename.startswith("/tmp/project/"):break
                if func.__qualname__!=owner.__name__+"."+n.func.attr or func.__code__.co_argcount<1 or func.__code__.co_varnames[0]!="self":break
                if func.__closure__ or any(isinstance(v,ast.Starred) for v in n.args) or any(k.arg is None for k in n.keywords):break
                if func.__code__.co_argcount!=len(n.args)+1 or n.keywords or func.__defaults__ or func.__kwdefaults__:break
                return {"receiver_site":list(position)}
    # Framework data models often signal absence through a final __getattr__
    # frame. Check the original lookup and exception identity, never replay it.
    lookup_frame=(type(err) is AttributeError and tb.tb_next is not None
        and tb.tb_next.tb_next is None and tb.tb_next.tb_frame.f_code.co_name=="__getattr__")
    if (tb.tb_next is None or lookup_frame) and any(type(err) is cls for cls in (AttributeError,KeyError,TypeError)):
        hint=read_hint(body,error_point(tb),err,lookup_frame)
        if hint:return {"usage_shape":hint}
    elif tb.tb_next:
        evidence=direct_rejection(body,tb,err)
        if evidence:return {"operation_error":evidence}
    return {}
loop_syntax=None
class InvalidJourney(ValueError):pass
class MissingReadout(Exception):pass
def missing_message():
    row=missing_readouts[0]
    return "第 "+str(row["line"])+" 行第 "+str(row["column"]+1)+" 字节的字典读取缺少指定字段，无法判定该读数"
def subsequent_read(err):
    if not any(type(err) is cls for cls in (TypeError,AttributeError,KeyError)):return False
    tb=BaseException.__traceback__.__get__(err)
    while tb and tb.tb_frame.f_code.co_filename!="<probe>":tb=tb.tb_next
    if not tb or tb.tb_next or tb.tb_frame.f_globals is not scope:return False
    point=error_point(tb)
    return any(point in continuations[event_point(row)] for row in missing_readouts)
try:
    async def run(body,expr):
        for tree,mode in ((body,"exec"),(ast.Expression(expr.value),"eval")):
            display.active=mode=="eval"
            value=eval(compile(tree,"<probe>",mode,ast.PyCF_ALLOW_TOP_LEVEL_AWAIT),scope)
            if inspect.isawaitable(value):value=await value
        return value
    def encode(v):
        if hasattr(v,"model_dump"):return v.model_dump(mode="json")
        if hasattr(v,"to_dict"):return v.to_dict()
        raise TypeError(type(v).__name__+" has no JSON representation")
    with contextlib.redirect_stdout(Sink()), contextlib.redirect_stderr(Sink()):
        if journey and len(sys.argv)>3:
            # A private namespace per document input. Never run on the host.
            for key,unit in json.loads(sys.argv[3]).items():
                namespace={"__name__":"doc_fixture"}
                exec(compile(unit,"<document-input>","exec"),namespace)
                scope[key]=namespace[key]
        program=ast.parse(code)
        if journey:
            imported_types.update(alias.name for node in program.body if isinstance(node,ast.ImportFrom)
                                  for alias in node.names if alias.name[:1].isupper())
            imported_types.update(node.attr for node in ast.walk(program) if isinstance(node,ast.Attribute)
                                  and node.attr[:1].isupper())
        dynamic={node.lineno for node in ast.walk(program) if isinstance(node,ast.Call)
            and isinstance(node.func,ast.Name) and node.func.id=="print"
            and any(isinstance(n,ast.Name) for a in node.args for n in ast.walk(a))}
        if any(isinstance(node,ast.Name) and node.id in {"__yz_call__","__yz_start_profile__","__yz_capture__","__yz_callback_site__","__yz_result__","__yz_fault__","__yz_entered__"} for node in ast.walk(program)):
            raise ValueError("reserved symbol")
        if journey:
            if any(isinstance(n,ast.Name) and n.id=="__yz_receiver__" for n in ast.walk(program)):
                raise ValueError("reserved symbol")
            tracked={n.args[1].id for n in ast.walk(program) if isinstance(n,ast.Call)
                and isinstance(n.func,ast.Name) and n.func.id=="callback_count" and len(n.args)==2
                and isinstance(n.args[1],ast.Name)}
            monitored_handlers.update({n.lineno:n.name for n in program.body
                if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef)) and n.name in tracked})
            tracked_methods={(n.args[1].value.id,n.args[1].attr) for n in ast.walk(program) if isinstance(n,ast.Call)
                and isinstance(n.func,ast.Name) and n.func.id=="callback_count" and len(n.args)==2
                and isinstance(n.args[1],ast.Attribute) and isinstance(n.args[1].value,ast.Name)}
            for cls in program.body:
                if isinstance(cls,ast.ClassDef):
                    for fn in cls.body:
                        if (isinstance(fn,(ast.FunctionDef, ast.AsyncFunctionDef))
                            and (cls.name,fn.name) in tracked_methods and len(fn.decorator_list)<=1):
                            if fn.decorator_list:
                                handler_lines[fn.decorator_list[0].lineno]=fn.lineno
                            else:
                                response_handlers.add(fn.lineno)
                            monitored_handlers[fn.lineno]=fn.name
            read_sites,continuations=_readout_sites(program)
            scope["__yz_receiver__"]=receiver
        program=ast.fix_missing_locations(Bind().visit(program))
        if native and (not program.body or not isinstance(program.body[-1],ast.Expr)):
            # A final statement must still run. Only a dict expression on the
            # path actually taken can produce a branch readout. Keep the
            # original call coordinates, control flow and exception semantics.
            slot="__yz_branch_result__"
            if any(isinstance(n,ast.Name) and n.id==slot for n in ast.walk(program)):
                raise ValueError("reserved symbol")
            scope[slot]=None
            def capture_terminal(block):
                if not block:return
                node=block[-1]
                if isinstance(node,ast.Expr) and isinstance(node.value,ast.Dict):
                    target=ast.copy_location(ast.Name(id=slot,ctx=ast.Store()),node)
                    block[-1]=ast.copy_location(ast.Assign(targets=[target],value=node.value),node)
                elif isinstance(node,ast.If):
                    capture_terminal(node.body)
                    capture_terminal(node.orelse)
                elif isinstance(node,(ast.With,ast.AsyncWith)):
                    capture_terminal(node.body)
                elif isinstance(node,(ast.Try,getattr(ast,"TryStar",ast.Try))):
                    capture_terminal(node.orelse or node.body)
                    for handler in node.handlers:capture_terminal(handler.body)
                elif isinstance(node,getattr(ast,"Match",())):
                    for case in node.cases:capture_terminal(case.body)
            capture_terminal(program.body)
            program.body.append(ast.parse(slot).body[0])
            ast.fix_missing_locations(program)
        expr=program.body.pop()
        # Library imports can dwarf execution. An import is never a user operation.
        # Enable profiling before the first actual statement, keeping __future__
        # imports and source line numbers unchanged.
        # Test clients can run an async callback inside a worker thread.
        # Register the same frame witness before a new thread begins. Otherwise
        # awaited calls made inside it are incorrectly journaled as abandoned.
        import threading
        def start_profile():
            if journey:threading.setprofile(trace)
            sys.setprofile(trace)
        scope["__yz_start_profile__"]=start_profile
        first=next((i for i,node in enumerate(program.body) if not isinstance(node,(ast.ImportFrom,ast.Import))),len(program.body))
        hook=ast.parse("__yz_start_profile__()").body[0]
        program.body.insert(first,hook)
        try:
            if mode.startswith("loop-"):
                mode=mode.removeprefix("loop-")
                raise SyntaxError
            setup=compile(program,"<probe>","exec")
            readout=compile(ast.Expression(expr.value),"<probe>","eval")
        except SyntaxError as fallback:
            if journey:loop_syntax=fallback
            value=asyncio.run(run(program,expr))
        else:
            exec(setup,scope)
            display.active=True
            value=eval(readout,scope)
            if inspect.isawaitable(value):value=asyncio.run(value)
        sys.setprofile(None)
        if journey:threading.setprofile(None)
        if journey and missing_readouts:
            raise MissingReadout(missing_message())
        if journey and not (pending or missed):
            if type(value) is not dict or not value or not all(type(k) is str and k.strip() for k in value):
                raise InvalidJourney("末行须返回非空字典，键为可识别的观测名")
        channel="value"
        if mode=="transcript":
            if value is not None:
                display.write(repr(value)+"\n")
            if not (pending or missed) and (not display.size or (value is None and not display.dynamic)):
                raise ValueError("no dynamic display in final prompt")
            value=display.head.removesuffix("\n") if display.size<=4096 else display.summary()
            channel="transcript" if display.size<=4096 else "transcript_stream"
        elif value is None and display.size and display.dynamic and mode=="observe":
            value=display.head.removesuffix("\n") if display.size<=4096 else display.summary()
            channel="printed" if display.size<=4096 else "printed_stream"
        try:
            result=json.loads(json.dumps(value,ensure_ascii=False,allow_nan=False,default=encode))
            structural=False
        except (ValueError,TypeError,RecursionError):
            # A schema preview is not an expected value or a business result.
            attrs=getattr(value,"__dict__",{})
            fields=sorted(k for k in attrs if isinstance(k,str) and k.isidentifier() and not k.startswith("_"))
            result={"type":type(value).__qualname__,"public_fields":fields,
                    "readable_fields":[k for k in fields if type(attrs[k]) in (bool,int,float,str,list,dict,tuple)]}
            structural=True
        def private_headers(item):
            if isinstance(item,dict):
                return any(k.lower()=="set-cookie" or private_headers(v) for k,v in item.items())
            if isinstance(item,list):
                return (len(item)==2 and isinstance(item[0],str) and item[0].lower()=="set-cookie") or any(private_headers(v) for v in item)
            return False
        if private_headers(result):
            raise ValueError("完整 Set-Cookie 不可归档，请仅采集 response_flags(response)")
        origins=[]
        for module in list(sys.modules.values()):
            if not isinstance(module,types.ModuleType):continue
            f=vars(module).get('__file__')
            if isinstance(f,str) and f.startswith('/tmp/project/') and pathlib.Path(f).resolve().is_relative_to('/tmp/project'):
                origins.append(str(pathlib.Path(f).resolve().relative_to('/tmp/project')))
        answer=dict(value=result,structural=structural,calls=trace_result(),channel=channel,
                    constructors=[dict(file=k[0],type=k[1],caller=v) for k,v in constructors.items()],
                    source_modules=len(set(origins)),example=sorted(set(origins))[:3])
except BaseException as e:
    sys.setprofile(None)
    answer=dict(error=type(e).__name__,detail=str(e)[:500],calls=trace_result())
    if journey and missing_readouts:
        if subsequent_read(e):
            answer=dict(error="MissingReadout",detail=missing_message(),calls=trace_result())
    elif journey:
        try:answer.update(diagnostics(e))
        except BaseException:pass
missed.extend(row[1] for row in pending.values())
for point in missed:journal.add("unawaited",point)
if missed and "error" not in answer:
    answer=dict(error="UnawaitedCoroutine",detail="有异步调用未执行，首个位置在第 "+str(missed[0][0])+" 行",calls=trace_result(),raw=answer)
if journey:
    if present_readouts:answer["present_readouts"]=present_readouts
    if missing_readouts:answer["missing_readouts"]=missing_readouts
# Drop auxiliary detail before it could crowd out a regular readout.
answer["journal"]=journal.output()
if native and forwarded:
    answer["forwarded"]=forwarded
    answer["callback_entries"]=callback_log
def serialize():
    return json.dumps(answer,ensure_ascii=False,separators=(",",":")).encode("utf-8",errors="backslashreplace")
wire=serialize()
if len(wire)>65536 and journey:
    answer.pop("usage_shape",None)
    answer.pop("present_readouts",None)
    answer.pop("operation_error",None)
    answer.pop("await_error",None)
    wire=serialize()
if len(wire)>65536:
    answer["journal"].update(events=[],complete=False)
    wire=serialize()
    if len(wire)>65536 and not journey:
        del answer["journal"]
        wire=serialize()
sys.stdout.buffer.write(wire)
""".replace("__READOUT_SITES__", inspect.getsource(_readout_sites)).replace(
    "__SCRATCH_INPUTS__", inspect.getsource(scratch_inputs)
)


def clean(text):
    return SECRET.sub("[REDACTED]", Redactor()(text))


# The guest journal is auxiliary evidence, not another business result.
# Clean print events separately: the normal redactor truncates a large JSON
# envelope, and must never turn an incomplete readout into an exact value.
_PRINT_SECRET = re.compile(
    r"""(?ix)(?<![\w])(?:authorization|cookie|api[_-]?key|password|token|secret)["']?\s*[:=]\s*\S"""
)


def _checked_journal(raw, code):
    if raw is None:
        return {}
    require(
        type(raw) is dict
        and set(raw) == {"count", "events", "complete", "sha256"}
        and type(raw["events"]) is list
        and type(raw["count"]) is int
        and type(raw["complete"]) is bool
        and raw["count"] >= len(raw["events"])
        and type(raw["sha256"]) is str
        and re.fullmatch(r"[a-f0-9]{64}", raw["sha256"]),
        "步骤摘要格式无效",
    )
    stamps = hashlib.sha256()
    lines = len(code.splitlines())
    prints = []
    scrub = Redactor()
    for i, e in enumerate(raw["events"], 1):
        require(
            isinstance(e, dict)
            and type(e.get("seq")) is int
            and e["seq"] == i
            and e.get("kind")
            in (
                "print",
                "call",
                "via",
                "construct",
                "unawaited",
                "decode",
                "handoff",
                "fault",
                "callback",
                "count",
                "flags",
            )
            and all(
                type(e.get(k)) is int
                for k in ("line", "end_line", "column", "end_column")
            )
            and 1 <= e["line"] <= e["end_line"] <= lines,
            "步骤没有绑定执行顺序或程序位置",
        )
        stamps.update(
            json.dumps(
                e, sort_keys=True, separators=(",", ":"), ensure_ascii=False
            ).encode()
            + b"\n"
        )
        meta = {k: v for k, v in e.items() if k != "text"}
        serialized = json.dumps(meta, ensure_ascii=False)
        require(
            scrub(serialized) == serialized and not SECRET.search(serialized),
            "步骤元数据含敏感内容",
        )
        if e["kind"] == "print":
            require(type(e.get("exact")) is bool, "缺少打印事件完整性标志")
            if not e["exact"]:
                require(not raw["complete"] and "text" not in e, "截断内容不能参与验收")
                continue
            text = e.get("text")
            require(
                isinstance(text, str)
                and len(text.encode()) == e.get("bytes")
                and hashlib.sha256(text.encode()).hexdigest() == e.get("sha256"),
                "打印内容与步骤摘要不符",
            )
            prints.append(e)
        else:
            require("text" not in e, "非打印步骤无正文")
    if raw["complete"]:
        require(
            raw["count"] == len(raw["events"]) and stamps.hexdigest() == raw["sha256"],
            "步骤摘要不符",
        )
    # Split writes can form one sensitive line. Remove text as a group so a
    # surviving prefix/suffix cannot leak part of the value across events.
    combined = "".join(e["text"] for e in prints)
    protected = (
        not raw["complete"]
        or bool(SECRET.search(combined) or _PRINT_SECRET.search(combined))
        or any(secret in combined for secret in scrub.values)
        or any(
            SECRET.search(e["text"]) or _PRINT_SECRET.search(e["text"]) for e in prints
        )
    )
    if protected:
        raw["complete"] = False
        for e in prints:
            e.pop("text", None)
            e.update(redacted=True, exact=False)
    return {"journal": raw}


def _public_hint(name):
    return (
        type(name) is str
        and len(name) <= 64
        and name.isidentifier()
        and not name.startswith("_")
        and not re.search(
            r"password|secret|token|cookie|authorization|apikey|credential|privatekey",
            name.replace("_", ""),
            re.I,
        )
    )


def _structure(obj, depth=0):
    if type(obj) is not dict or depth > 4:
        return False
    kind = obj.get("kind")
    if kind in ("object", "mapping"):
        fields = obj.get("fields", {})
        return (
            set(obj) <= {"kind", "fields"}
            and type(fields) is dict
            and all(
                _public_hint(k) and _structure(v, depth + 1) for k, v in fields.items()
            )
        )
    if kind in ("list", "tuple"):
        return set(obj) <= {"kind", "items"} and (
            "items" not in obj or _structure(obj["items"], depth + 1)
        )
    return set(obj) == {"kind"} and kind in ("str", "bool", "bytes", "int", "float")


def _get_hint_bound(body, value, hint, data, events):
    if (
        data.get("error") != "AttributeError"
        or not isinstance(value, ast.Call)
        or not isinstance(value.func, ast.Attribute)
        or value.func.attr != "get"
        or not isinstance(value.func.value, ast.Name)
        or value.func.value.id != hint["root"]
        or value.keywords
        or len(value.args) != 1
        or not isinstance(value.args[0], ast.Constant)
        or not _public_hint(hint["missing_get"])
        or value.args[0].value != hint["missing_get"]
        or (value.func.lineno, value.func.col_offset) != (hint["line"], hint["column"])
        or (value.lineno, value.col_offset) != (hint["line"], hint["column"])
        or hint["shape"]["kind"] != "object"
        or not hint["shape"].get("fields")
        or "get" in hint["shape"]["fields"]
    ):
        return False
    detail = data.get("detail")
    if type(detail) is not str or not re.fullmatch(
        r"'[^'\n]+' object has no attribute 'get'", detail
    ):
        return False
    for stmt in reversed(body[:-1]):
        if not any(
            isinstance(n, ast.Name)
            and n.id == hint["root"]
            and isinstance(n.ctx, (ast.Store, ast.Del))
            for n in ast.walk(stmt)
        ):
            continue
        if not isinstance(stmt, (ast.Assign, ast.AnnAssign)):
            return False
        targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
        if (
            len(targets) != 1
            or not isinstance(targets[0], ast.Name)
            or targets[0].id != hint["root"]
        ):
            return False
        call = stmt.value
        if isinstance(call, ast.Await):
            call = call.value
        if not isinstance(call, ast.Call):
            return False
        for event in reversed(events):
            if (
                event["line"],
                event["column"],
                event["end_line"],
                event["end_column"],
            ) == (call.lineno, call.col_offset, call.end_lineno, call.end_col_offset):
                return event.get("direct") is True and event.get("kind") in (
                    "call",
                    "construct",
                )
        return False
    return False


def _journey_error(data, code, receipt):
    """Hints cannot stand in for output. Keep only fields tied to this probe."""
    journal = receipt.get("journal", {})
    if (
        not journal.get("complete")
        or not journal.get("events")
        or any(e["kind"] == "unawaited" for e in journal["events"])
    ):
        return {}
    if "receiver_site" in data:
        from .harness_goals import bind_receiver

        if {
            "usage_shape",
            "operation_error",
            "value",
            "await_error",
            "raw",
        }.intersection(data):
            return {}
        try:
            roots = [
                n.module.split(".")[0]
                for n in ast.parse(code).body
                if isinstance(n, ast.ImportFrom) and n.module
            ]
            if bind_receiver(code, {**data, **receipt}, roots):
                return {"receiver_site": data["receiver_site"]}
        except (
            TypeError,
            ValueError,
            AttributeError,
            KeyError,
            IndexError,
            RecursionError,
            OverflowError,
        ):
            pass
        return {}
    if "await_error" in data:
        from .harness_setup import _extra_await_node

        try:
            if _extra_await_node(code, {**data, **receipt}) is not None:
                return {"await_error": data["await_error"]}
        except (
            TypeError,
            ValueError,
            SyntaxError,
            AttributeError,
            KeyError,
            IndexError,
            RecursionError,
            OverflowError,
        ):
            pass
        return {}
    op = data.get("operation_error")
    hint = data.get("usage_shape")
    if (type(op) is dict) == (type(hint) is dict):
        return {}
    try:
        serial = json.dumps(op or hint, ensure_ascii=False)
        if clean(serial) != serial or _PRINT_SECRET.search(serial):
            return {}
        body = ast.parse(code).body
        final = body[-1]
        if not isinstance(final, ast.Expr) or not isinstance(final.value, ast.Dict):
            return {}
        if type(op) is dict:
            from .harness_rejection import _domain

            location = ("line", "column", "end_line", "end_column")
            extra = set()
            if "propagation" in op:
                if not (
                    any(isinstance(item, ast.ClassDef) for item in body[:-2])
                    and type(op["propagation"]) is list
                    and op["propagation"]
                    and all(
                        type(v) is dict
                        and set(v) == {"file", "line", "function"}
                        and type(v["file"]) is str
                        and not Path(v["file"]).is_absolute()
                        and ".." not in Path(v["file"]).parts
                        and type(v["line"]) is int
                        and v["line"] > 0
                        and type(v["function"]) is str
                        and all(n.isidentifier() for n in v["function"].split("."))
                        for v in op["propagation"]
                    )
                    and type(op.get("origin_line")) is int
                    and op["origin_line"] == op["propagation"][-1]["line"]
                ):
                    return {}
                extra = {"propagation", "origin_line"}
            if set(op) != {
                *extra,
                "type",
                "seq",
                "file",
                "function",
                "definition",
                "raised",
                "prior_complete",
                *location,
            }:
                return {}
            if not all(
                type(op[k]) is int for k in (*location, "seq", "definition", "raised")
            ):
                return {}
            if (
                op["type"] != data["error"]
                or not _public_hint(op["type"])
                or not _domain(op["type"])
                or type(op["file"]) is not str
                or Path(op["file"]).is_absolute()
                or ".." in Path(op["file"]).parts
                or not all(
                    _public_hint(part)
                    for part in op["function"].removesuffix(".__init__").split(".")
                )
                or op["prior_complete"] is not True
                or not 0 < op["definition"] <= op["raised"]
            ):
                return {}
            event = journal["events"][-1]
            if (
                event.get("kind") != "call"
                or event.get("direct") is not True
                or event.get("function")
                != f"{op['file']}:{op['definition']}:{op['function']}"
                or any(op[k] != event[k] for k in (*location, "seq"))
            ):
                return {}
            stmt = body[-2]
            if not isinstance(stmt, (ast.Expr, ast.Assign, ast.AnnAssign)):
                return {}
            call = stmt.value
            if isinstance(call, ast.Await):
                call = call.value
            if not isinstance(call, ast.Call) or not isinstance(
                call.func, (ast.Name, ast.Attribute)
            ):
                return {}
            if (
                call.func.id if isinstance(call.func, ast.Name) else call.func.attr
            ) != op["function"].removesuffix(".__init__").split(".")[-1]:
                return {}
            if tuple(op[k] for k in location) != (
                call.lineno,
                call.col_offset,
                call.end_lineno,
                call.end_col_offset,
            ):
                return {}
            return {"operation_error": op}
        if (
            data["error"] not in ("AttributeError", "KeyError", "TypeError")
            or set(hint)
            not in (
                {"line", "column", "output", "root", "shape"},
                {"line", "column", "output", "root", "shape", "missing_get"},
            )
            or not _public_hint(hint["output"])
            or not _public_hint(hint["root"])
            or type(hint["line"]) is not int
            or type(hint["column"]) is not int
            or not _structure(hint["shape"])
        ):
            return {}
        for key, value in zip(final.value.keys, final.value.values):
            if not isinstance(key, ast.Constant) or key.value != hint["output"]:
                continue
            if "missing_get" in hint:
                if _get_hint_bound(body, value, hint, data, journal["events"]):
                    return {"usage_shape": hint}
                continue
            for node in ast.walk(value):
                if isinstance(node, ast.Attribute) and node.attr == "get":
                    continue
                if not isinstance(node, (ast.Attribute, ast.Subscript)) or (
                    node.lineno,
                    node.col_offset,
                ) != (hint["line"], hint["column"]):
                    continue
                root = node.value
                while isinstance(root, (ast.Attribute, ast.Subscript)):
                    root = root.value
                if isinstance(root, ast.Name) and root.id == hint["root"]:
                    return {"usage_shape": hint}
    except (
        IndexError,
        ValueError,
        KeyError,
        TypeError,
        SyntaxError,
        AttributeError,
        RecursionError,
    ):
        return {}
    return {}


def _checked_readouts(data, code):
    """Bind field presence to the submitted projection, independent of values."""
    fields = ("line", "column", "end_line", "end_column")
    keys = ("missing_readouts", "present_readouts")
    if not any(k in data for k in keys):
        require(data.get("error") != "MissingReadout", "缺失读数没有原始位置")
        return {}
    sites, _ = _readout_sites(ast.parse(code))
    seen = {}
    rows = {}
    for key in keys:
        if key not in data:
            continue
        values = data.pop(key)
        require(type(values) is list and values, "读数位置须为非空列表")
        for row in values:
            require(
                type(row) is dict
                and set(row) == {"output", *fields}
                and type(row["output"]) is str
                and clean(row["output"]) == row["output"]
                and not _PRINT_SECRET.search(row["output"])
                and all(type(row[k]) is int for k in fields),
                "读数位置格式异常",
            )
            site = tuple(row[k] for k in fields)
            kind, emitted = seen.setdefault(site, (key, set()))
            require(
                row["output"] in sites.get(site, {})
                and row["output"] not in emitted
                and kind == key,
                "读数位置与原程序不一致",
            )
            emitted.add(row["output"])
        rows[key] = values
    require(
        all(emitted == sites[site].keys() for site, (_, emitted) in seen.items()),
        "字典读数遗漏关联输出",
    )
    if "missing_readouts" in rows:
        require(
            data.get("error") and "value" not in data and "operation_error" not in data,
            "缺失读数不能作为业务观测",
        )
    if data.get("error") == "MissingReadout":
        require("missing_readouts" in rows, "缺少字段读取回执")
        row = rows["missing_readouts"][0]
        data["detail"] = (
            f"第 {row['line']} 行第 {row['column'] + 1} 字节的字典读取缺少指定字段，无法判定该读数"
        )
    return rows


def observe(root, image, code, mode="value", inputs=None):
    require(
        isinstance(code, str) and not SECRET.search(code) and "\0" not in code,
        "不能包含凭据或空字符",
    )
    if mode in ("journey", "loop-journey", "native-journey"):
        from .harness_proof import validate_readouts

        validate_readouts(ast.parse(code).body)
    # The host never evaluates or imports the model's program.
    require(re.fullmatch("sha256:[a-f0-9]{64}", image), "未绑定运行镜像")
    # Each observation gets a fresh, read-only snapshot and a private tmpfs.
    # No per-example copy of the entire working tree or state shared by probes.
    from ..verifyagent.source_runner import LIMITS, removable_container
    from .harness_snapshot import cache_args, mount

    extra_mount, interpreter_flags = cache_args(root, image)
    version = getattr(root, "generated", None)
    if version and "text" in version:
        require(version["image"] == image, "生成模块与镜像不符")

    with removable_container() as name:
        limits = ["--memory=1250m" if a.startswith("--memory=") else a for a in LIMITS]
        docker(
            "run",
            "--rm",
            "-d",
            "--name",
            name,
            "--network=none",
            *limits,
            "--mount",
            mount(root),
            *extra_mount,
            "--env=PYTHONDONTWRITEBYTECODE=1",
            "--entrypoint",
            "/bin/sleep",
            image,
            "120",
        )
        # Bound evidence on export only. An RLIMIT_FSIZE set on the
        # interpreter also truncates temporary databases and their journals.
        # The fresh networkless guest already has a private size-limited tmpfs.
        command = (
            f'python -I{interpreter_flags} -c "$1" "$2" "$3" "$4" "$5" >/tmp/observation 2>/tmp/probe-error'
            " && head -c 65537 /tmp/observation"
        )
        proc = docker(
            "exec",
            name,
            "sh",
            "-c",
            command,
            "probe",
            DRIVER,
            code,
            mode,
            json.dumps(inputs or {}, ensure_ascii=False),
            json.dumps(version) if version and "text" in version else "",
            timeout=55,
            capture=True,
            check=False,
        )
    raw = proc.stdout
    require(proc.returncode == 0 and 0 < len(raw) <= 65536, "探测没有产生有效观测")
    data = json.loads(raw)
    require(isinstance(data, dict), "探测记录格式无效")
    journal = _checked_journal(data.pop("journal", None), code)
    if mode in ("journey", "loop-journey", "native-journey"):
        journal.update(_checked_readouts(data, code))
    if "error" in data:
        if data.get("error") == "UnawaitedCoroutine" and isinstance(
            data.get("raw"), dict
        ):
            evidence = json.dumps(data["raw"], ensure_ascii=False)
            if clean(evidence) == evidence and not _PRINT_SECRET.search(evidence):
                journal["raw"] = data["raw"]
        if mode in ("journey", "loop-journey", "native-journey"):
            journal.update(_journey_error(data, code, journal))
        return {
            **journal,
            "calls": [
                c
                for c in data.get("calls", [])
                if isinstance(c, dict) and clean(str(c)) == str(c)
            ],
            "error": clean(str(data["error"])),
            "detail": clean(str(data.get("detail", ""))),
        }
    require("value" in data, "观测缺少业务返回值")
    require(
        type(data.get("source_modules")) is int and data["source_modules"] > 0,
        "未加载当前源码，观测不计入结果",
    )
    encoded = json.dumps(data, ensure_ascii=False)
    require(
        clean(encoded) == encoded and not _PRINT_SECRET.search(encoded),
        "观测含敏感内容或超过可复核范围，已拒绝记录",
    )
    data.update(journal)
    return data


def check_program(code, *, transcript=False):
    require(
        isinstance(code, str) and not SECRET.search(code) and "\x00" not in code,
        "用例含有敏感或非法输入",
    )
    program = ast.parse(code)
    require(
        program.body
        and isinstance(program.body[-1], ast.Expr)
        and not isinstance(program.body[-1].value, ast.Constant)
        and any(isinstance(n, (ast.Import, ast.ImportFrom)) for n in ast.walk(program))
        and any(isinstance(n, ast.Call) for n in ast.walk(program)),
        "代码须导入项目并实际调用，最后一行是待观察的表达式，不能是常量",
    )
    last = program.body[-1].value
    require(
        transcript
        or not (
            isinstance(last, ast.Call)
            and isinstance(last.func, ast.Name)
            and last.func.id == "print"
        ),
        "print 的返回值是 None，请把最后一行改为直接返回业务表达式，去掉 print 外层",
    )
    require(
        not any(isinstance(n, ast.Assert) for n in ast.walk(program)),
        "预期与执行分开，使用表达式返回真实结果",
    )


def case(root, docs, args, *, end=None, transcript=False):
    code = args["code"]
    check_program(code, transcript=transcript)
    from .harness_coverage import missing

    unknown = missing(code)
    require(not unknown, "缺少上下文定义，请补充初始化或导入 " + ", ".join(unknown))
    require(
        args["path"] in docs and type(args["line"]) is int and args["line"] > 0,
        "请提供目录中的文档和行号",
    )
    ref = citation(root, args["path"], args["line"], end)
    require(clean(ref["quote"]) == ref["quote"], "不可公开的引文")
    title = args["title"]
    require(isinstance(title, str) and title.strip(), "缺少测试目的")
    expected = args.get("expected")
    require(
        expected is None
        or isinstance(expected, str)
        and expected.strip()
        and expected in ref["quote"],
        "预期必须是文档该行明确给出的连续原文，无明确预期请省略",
    )
    require(isinstance(title, str) and clean(title) == title, "标题包含敏感配置")
    spec = dict(title=title, source=ref, program=code, expected=expected)
    return dict(id=digest(spec), **spec)


def matches(value, expected):
    """Compare JSON observations with Python or JSON literals without coercing types."""
    if isinstance(value, str) and value == expected:
        return True
    for parse in (json.loads, ast.literal_eval):
        try:
            parsed = parse(expected)
            if isinstance(value, str):
                return isinstance(parsed, str) and parsed == value
            return json.dumps(parsed, sort_keys=True, allow_nan=False) == json.dumps(
                value, sort_keys=True, allow_nan=False
            )
        except (SyntaxError, ValueError, TypeError, RecursionError):
            continue
    return False


def result(spec, observed):
    if "error" in observed:
        return "unresolved"
    if spec["expected"] is None:
        if not observed.get("calls") and observed.get("constructors"):
            return "constructed"
        return "observed"
    value = observed["value"]
    if (
        observed.get("channel") == "transcript_stream"
        and spec.get("goal", {}).get("basis") == "transcript"
    ):
        import hashlib
        import textwrap

        expected = (textwrap.dedent(spec["expected"]) + "\n").encode()
        same = (
            value["bytes"] == len(expected)
            and value["sha256"] == hashlib.sha256(expected).hexdigest()
        )
        return "consistent" if same else "difference"
    if spec.get("goal"):
        from .harness_contracts import matches as compare

        return (
            "consistent"
            if compare(value, spec["expected"], spec["goal"]["basis"])
            else "difference"
        )
    return "consistent" if matches(value, spec["expected"]) else "difference"


class Index:
    def __init__(self, root, scope):
        self.root = root
        self.docs = scope.docs
        self.files = {}
        for f in sorted(root.rglob("*")):
            if (
                f.is_file()
                and not f.is_symlink()
                and f.resolve().is_relative_to(root.resolve())
            ):
                name = f.relative_to(root).as_posix()
                if (
                    name in self.docs
                    or f.suffix.lower()
                    in {
                        ".py",
                        ".js",
                        ".go",
                        ".java",
                        ".ts",
                        ".rs",
                        ".toml",
                        ".php",
                        ".tsx",
                        ".ini",
                        ".yaml",
                        ".yml",
                        ".md",
                        ".rst",
                        ".kt",
                        ".cs",
                        ".rb",
                        ".json",
                        ".txt",
                    }
                    or f.name in {"Makefile", "Dockerfile", "go.mod", "Gemfile"}
                ):
                    self.files[name] = f

    def rows(self, kind, query):
        if kind != "read":
            query = query.casefold()
        if kind == "files":
            yield from (x for x in self.files if query in x.casefold())
        elif kind in {"docs", "code"}:
            require(query.strip(), "全文搜索需要关键词")
            for name in self.docs if kind == "docs" else self.files:
                if kind == "code" and (
                    name in self.docs
                    or Path(name).suffix
                    not in {
                        ".py",
                        ".ts",
                        ".js",
                        ".rs",
                        ".go",
                        ".java",
                        ".php",
                        ".kt",
                        ".rb",
                        ".cs",
                    }
                ):
                    continue
                body = (
                    self.docs[name]
                    if kind == "docs"
                    else self.files[name].read_text(errors="replace")
                )
                if query not in body.casefold():
                    continue
                for n, line in enumerate(body.splitlines(), 1):
                    if query in line.casefold() and not SECRET.search(line):
                        yield f"{name}:{n} {clean(line.strip())[:230]}"
        else:
            require(kind == "read" and query in self.files, "路径未登记，先查 files")
            for n, line in enumerate(
                self.files[query].read_text(errors="replace").splitlines(), 1
            ):
                yield f"{n} {clean(line)[:420]}"

    def lookup(self, kind, query, offset=0):
        require(
            type(offset) is int and offset >= 0 and isinstance(query, str),
            "检索参数无效",
        )
        from itertools import islice

        size = 30 if kind == "read" else 12
        rows = list(islice(self.rows(kind, query), offset, offset + size + 1))
        return dict(
            rows=rows[:size], next_offset=offset + size if len(rows) > size else None
        )


def examples(docs):
    """Index public documentation without consulting tests or inspecting return values."""
    import textwrap

    grouped = {}
    seen = set()
    for path, body in docs.items():
        from .harness_inputs import python_blocks

        for line, raw in python_blocks(body):
            code = textwrap.dedent(raw).strip("\n")
            if code in seen or SECRET.search(code) or clean(code) != code:
                continue
            try:
                program = ast.parse(code)
            except (SyntaxError, ValueError, RecursionError):
                continue
            imports = [
                n.module
                for n in program.body
                if isinstance(n, ast.ImportFrom) and n.module
            ]
            imports.extend(
                a.name
                for n in program.body
                if isinstance(n, ast.Import)
                for a in n.names
            )
            if not imports or not any(
                isinstance(n, ast.Call) for n in ast.walk(program)
            ):
                continue
            seen.add(code)
            start = line + len(raw) - len(raw.lstrip("\n"))
            lines = code.splitlines()
            signals = [
                n
                for n, x in enumerate(lines)
                if re.search(
                    r"(?i)assert .+==|#\s*(?:输出|output|=>|returns?|结果)|#\s*[-+]?\d+",
                    x,
                )
            ]
            # Prefer independently runnable examples with explicit public outcomes.
            score = (
                bool(signals) and any(isinstance(n, ast.Assert) for n in program.body),
                not any(
                    isinstance(n, (ast.AsyncFunctionDef, ast.Await))
                    for n in ast.walk(program)
                ),
                bool(signals),
                not re.search(
                    r"(?i)https?://|api[_-]?key|127\.0\.0\.1|\.connect\(", code
                ),
                any("from " + module in code for module in imports),
                -len(code),
            )
            grouped.setdefault(path, []).append(
                (
                    score,
                    dict(
                        path=path,
                        start=start,
                        line=start + (signals[0] if signals else len(lines) - 1),
                        code=code,
                    ),
                )
            )
    # Interleave files so the initial search window covers multiple topics.
    for group in grouped.values():
        group.sort(key=lambda x: x[0], reverse=True)
    ranked = [
        item
        for _, _, item in sorted(
            [
                (rank, tuple(-j for j in score), row)
                for group in grouped.values()
                for rank, (score, row) in enumerate(group)
            ],
            key=lambda x: x[:2],
        )
    ]

    # Translations and duplicate examples should not crowd out other interfaces.
    # Keep every example searchable, promoting each imported API family once.
    primary, rest, families = [], [], set()
    for item in ranked:
        tree = ast.parse(item["code"])
        signature = tuple(
            sorted(
                (getattr(n, "module", "") or "", a.name)
                for n in tree.body
                if isinstance(n, (ast.Import, ast.ImportFrom))
                for a in n.names
            )
        )
        (rest if signature in families else primary).append(item)
        families.add(signature)
    return primary + rest


def behavior(spec):
    # Keep counterexamples that exercise a different program or a different expectation.
    return digest(
        [
            ast.dump(ast.parse(spec["program"])),
            spec["expected"],
            spec.get("goal", {}).get("basis") == "transcript",
        ]
    )


def pending_feedback(trials, docs):
    # Compact views for the model only. These do not replace or mutate the receipts.
    rows = []
    for i, t in enumerate(trials):
        c = t["case"]
        ref = c["source"]
        obs = t["observed"]
        row = dict(
            index=i,
            title=c["title"],
            path=ref["path"],
            line=ref["line"],
            quote=ref["quote"][:360],
            state=t["state"],
            observation=clean(str(obs.get("detail", obs.get("value"))))[:340],
        )
        if t["state"] in {"unresolved", "difference"}:
            row.update(program=c["program"][:2100], expected=c["expected"])
            sample = next(
                (
                    a
                    for a in trials
                    if a["state"] == "consistent"
                    and (
                        a["case"]["title"] == c["title"]
                        or (c["expected"] and c["expected"] == a["case"]["expected"])
                    )
                ),
                None,
            )
            if sample:
                row["related_imports"] = [
                    line
                    for line in sample["case"]["program"].splitlines()
                    if line.strip().startswith(("from ", "import "))
                ][:10]
            if t["state"] == "unresolved":
                lines = docs.get(ref["path"], "").splitlines()
                row["document_imports"] = [
                    line[:220]
                    for line in lines[: ref["line"]]
                    if line.startswith(("from ", "import ")) and clean(line) == line
                ][-10:]
        rows.append(row)
    ordered = sorted(
        rows,
        key=lambda x: {
            "unresolved": 0,
            "difference": 1,
            "consistent": 2,
            "observed": 3,
        }[x["state"]],
    )
    selected = []
    remaining = 6100
    for item in ordered:
        size = len(json.dumps(item, ensure_ascii=False))
        if size <= remaining:
            selected.append(item)
            remaining -= size
    return {"total": len(rows), "focus": selected, "other": len(rows) - len(selected)}
