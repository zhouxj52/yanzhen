"""Resolve declared browser delivery paths without interpreting project code.

A COPY from a named build stage is useful only if the selected framework
settings bind that exact directory as a template and static asset location.
Only the index and its built static files enter the temporary service tree.
"""
from __future__ import annotations
import ast
from hashlib import sha256
from pathlib import Path, PurePosixPath
import re
import shlex

from .formats import require
from .runtime import container_recipes
from .static_delivery import static_prefix

PATH = r"[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)*"


def declarations(file):
    tree=ast.parse(file.read_bytes())
    result={}
    parents=[]
    for stmt in tree.body:
        if isinstance(stmt,ast.ImportFrom) and any(a.name=="*" for a in stmt.names):
            require(stmt.level==1 and re.fullmatch(r"\w+",stmt.module or ""),"设置来源不唯一")
            parents.append(file.with_name(stmt.module+".py"))
        if isinstance(stmt,ast.Assign) and len(stmt.targets)==1 and isinstance(stmt.targets[0],ast.Name):
            name=stmt.targets[0].id
            if name in {"BASE_DIR","ROOT_URLCONF","STATIC_URL","TEMPLATES","STATICFILES_DIRS"}:
                require(name not in result,"同一设置赋值多次")
                result[name]=stmt.value
    return result,parents


def directory(value):
    if isinstance(value,ast.Call) and not value.keywords and ast.unparse(value.func) in ("path.join","os.path.join"):
        first,*args = value.args
    else:
        first=value
        args=[]
        while isinstance(first,ast.BinOp) and isinstance(first.op,ast.Div):
            args.insert(0,first.right)
            first=first.left
    require(isinstance(first,ast.Name) and first.id=="BASE_DIR" and args and all(
        isinstance(arg,ast.Constant) and isinstance(arg.value,str) and re.fullmatch(PATH,arg.value)
        for arg in args),"静态目录未锚定应用根目录")
    return Path(*(arg.value for arg in args))


def settings_binding(root, app, settings):
    require(app.resolve().is_relative_to(root.resolve()) and settings.resolve().is_relative_to(app.resolve()),
            "设置不在应用内")
    config,parents=declarations(settings)
    sources=[settings]
    if parents:
        (parent,)=parents
        require(not config and not parent.is_symlink() and parent.resolve().is_relative_to(app.resolve()),
                "继承的设置有覆盖")
        config,remainder=declarations(parent)
        require(not remainder,"静态设置间接继承")
        sources.append(parent)
    base=sources[-1]
    expr=ast.unparse(config["BASE_DIR"])
    # Evaluate only common paths relative to the literal __file__, not arbitrary expressions.
    target=base
    while re.fullmatch(r"(?:os\.)?path\.dirname\(.*\)",expr):
        target=target.parent
        expr=expr[expr.index("(")+1:-1]
    if expr.startswith("Path(__file__)"):
        expr=expr.removeprefix("Path(__file__)").removeprefix(".resolve()")
        require(re.fullmatch(r"(?:\.parent)+",expr),"动态 BASE_DIR")
        for _ in range(expr.count(".parent")):
            target=target.parent
    else:
        require(re.fullmatch(r"(?:os\.)?path\.abspath\(__file__\)|__file__",expr),"动态 BASE_DIR")
    require(target==app,"BASE_DIR 指向另一应用")
    template_dirs=[]
    for backend in config["TEMPLATES"].elts:
        for key,value in zip(backend.keys,backend.values,strict=True):
            if isinstance(key,ast.Constant) and key.value=="DIRS":
                template_dirs.extend(directory(x) for x in value.elts)
    static=[directory(x) for x in config["STATICFILES_DIRS"].elts]
    (dest,)=[d for d in template_dirs if static.count(d/"static")==1]
    prefix=static_prefix(base)
    require(prefix and dest.name in ("dist","build","out") and "static" not in dest.parts,
            "没有明确的构建和静态资源根目录")
    urlconf=ast.literal_eval(config["ROOT_URLCONF"])
    require(isinstance(urlconf,str) and re.fullmatch(r"\w+(?:\.\w+)*",urlconf),"路由入口异常")
    routes=app.joinpath(*urlconf.split(".")).with_suffix(".py")
    require(not routes.is_symlink() and routes.resolve().is_relative_to(app.resolve()),"路由越界")
    calls=ast.walk(ast.parse(routes.read_bytes()))
    require(any(isinstance(n,ast.Call) and ast.unparse(n.func) in {"TemplateView.as_view","generic.TemplateView.as_view"}
            and any(k.arg=="template_name" and isinstance(k.value,ast.Constant) and k.value.value=="index.html"
                    for k in n.keywords) for n in calls),"没有声明页面模板")
    return (app/dest).relative_to(root).as_posix(),prefix,sources+[routes]


def docker_bindings(text,rel,output,prefix):
    """Literal copy from a named JS build stage into the final application stage."""
    stages=[]
    for line in re.sub(r"\\\r?\n"," ",text).splitlines():
        parts=line.strip().split(None,1)
        if len(parts)!=2 or line.lstrip().startswith("#"):
            continue
        key,raw=parts[0].upper(),parts[1]
        if key=="FROM":
            match=re.search(r"(?i)\s+as\s+([a-z0-9_-]+)\s*$",raw)
            stages.append(dict(name=match[1] if match else None,copy=[],env=[],work=[],build=False))
        elif stages:
            row=stages[-1]
            if key=="COPY":
                parts=shlex.split(raw)
                src=[v for v in parts if not v.startswith("--")]
                names=[v.split("=",1)[1] for v in parts if v.startswith("--from=")]
                if len(src)==2 and len(names)<=1:
                    row["copy"].append((names[0] if names else None,*src))
            elif key=="WORKDIR":
                row["work"].append(raw.strip())
            elif key=="ENV":
                for item in shlex.split(raw):
                    k,_,v=item.partition("=")
                    if k in {"PUBLIC_PATH","ASSET_PREFIX","PUBLIC_URL","BASE_URL"}:
                        row["env"].append((k,v))
            elif key=="RUN" and re.search(r"(?:^|\s)(?:npm run|yarn(?: run)?|pnpm(?: run)?) build(?:\s|$)",raw):
                row["build"]=True
    if len(stages)<2:
        return
    final=stages[-1]
    for stage in stages[:-1]:
        name=stage["name"]
        if not name or sum(s["name"]==name for s in stages)!=1 or not stage["build"]:
            continue
        if len(stage["work"])!=1 or not re.fullmatch("/"+PATH,stage["work"][0]):
            continue
        work=PurePosixPath(stage["work"][0])
        if not any(not a and str(PurePosixPath(b))==rel and PurePosixPath(c)==work
                   for a,b,c in stage["copy"]):
            continue
        env=stage["env"]
        if len(dict(env))!=len(env) or any(not re.fullmatch(re.escape(prefix)+r"(?:[a-zA-Z0-9_-]+/)*",v)
                                            for _,v in env):
            continue
        for actor,src,dst in final["copy"]:
            if actor!=name or not re.fullmatch("/"+PATH+"/?",src) or not re.fullmatch("/"+PATH+"/?",dst):
                continue
            if PurePosixPath(src).parent!=work or PurePosixPath(src).name not in {"dist","build","out"}:
                continue
            for who,context,location in final["copy"]:
                if who or context not in (".","./") or not re.fullmatch(r"/(?:"+PATH+"/?)?",location):
                    continue
                if PurePosixPath(location)/output==PurePosixPath(dst):
                    yield dict(protocol="container-static/v1",stage=name,
                               build_output=(Path(rel)/PurePosixPath(src).name).as_posix(),
                               destination=output,prefix=prefix,env=dict(env))


def native(root,rel,project):
    """Find the same container contract from the sealed job, never raw build flags."""
    from .environments import django_root
    from .runtime import settings_module
    module=project.get("django_settings")
    if not isinstance(module,str) or not re.fullmatch(r"[a-zA-Z_]\w*(?:\.[a-zA-Z_]\w*)+",module):
        return
    app=django_root(root)
    if not app or settings_module(app)!=module:
        return
    settings=app.joinpath(*module.split(".")).with_suffix(".py")
    if settings.is_file() and not settings.is_symlink():
        return declared(root,rel,app,settings)


def declared(root,rel,app,settings):
    if not re.fullmatch(PATH,rel):
        return
    try:
        dest,prefix,sources=settings_binding(root,app,settings)
        options=[]
        for file in container_recipes(root):
            for row in docker_bindings(file.read_text("utf-8-sig"),rel,dest,prefix):
                row["settings"]=sources[-2].relative_to(root).as_posix()
                row["sources"]=[dict(path=p.relative_to(root).as_posix(),sha256=sha256(p.read_bytes()).hexdigest())
                                for p in [*sources,file]]
                options.append(row)
        if len(options)==1:
            return options[0]
    except (SyntaxError,KeyError,ValueError,IndexError,AttributeError,RecursionError,TypeError,OSError):
        return
