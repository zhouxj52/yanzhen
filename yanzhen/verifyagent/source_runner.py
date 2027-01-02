"""Disposable offline Flask/pytest containers. Only the HTTP observer sees the response."""
import ast
from contextlib import contextmanager
import hashlib
import io
import json
import re
import subprocess
import tokenize
import uuid


IMAGE = "yanzhen-python-runner:1"


def _watch(args, progress, idle, capture):
    """Measure idle time instead of the total size or duration of the build."""
    import tempfile
    import time
    with tempfile.TemporaryFile() as stream, subprocess.Popen(
            ["docker", *args], stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            stdout=stream) as proc:
        try:
            last = time.monotonic()
            while True:
                try:
                    proc.wait(timeout=min(idle, 20))
                    break
                except subprocess.TimeoutExpired:
                    if progress(stream):
                        last = time.monotonic()
                    elif getattr(progress,"idle_seconds",lambda elapsed:elapsed)(time.monotonic()-last)>=idle:
                        raise
            stream.seek(0)
            data = getattr(progress,"read_output",lambda f:f.read())(stream) if capture else None
            return subprocess.CompletedProcess(["docker", args[0]], proc.returncode, stdout=data)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()


def docker(*args, timeout=25, capture=False, check=True, progress=None):
    copying = len(args) == 6 and args[0] == "exec" and args[2:] == ("cp", "-R", "/source", "/tmp/project")
    try:
        result = _watch(args, progress, timeout, capture) if progress else subprocess.run(
            ["docker", *args], timeout=timeout, check=False, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
            stderr=subprocess.PIPE if copying else subprocess.DEVNULL,
        )
    except subprocess.TimeoutExpired:
        # Do not expose env values or the test command in exception chains.
        raise ValueError("Docker 执行器操作超时 " + args[0]) from subprocess.TimeoutExpired(
            ["docker", args[0]], timeout
        )
    except OSError as exc:
        raise ValueError("Docker 执行器不可用或已超时") from exc
    if check and result.returncode:
        raise ValueError("隔离环境操作失败：" + args[0])
    return result


def image_id(*, timeout=25):
    result = docker("image", "inspect", "--format", "{{.Id}}", IMAGE,
                    timeout=timeout, capture=True, check=False)
    value = result.stdout.decode().strip()
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", value):
        raise ValueError("需要先构建本地 Flask / pytest 执行镜像，见 README")
    return value


def flask_entries(root):
    entries = {}
    for path in sorted(root.rglob("*.py")):
        parts = list(path.relative_to(root).with_suffix("").parts)
        if parts[-1] == "__init__":
            parts.pop()
        if not parts or not all(part.isidentifier() for part in parts):
            continue
        try:
            tree = ast.parse(path.read_bytes())
        except (ValueError, SyntaxError):
            continue
        module = ".".join(parts)
        for node in tree.body:
            if isinstance(node, ast.FunctionDef) and node.name == "create_app":
                entries[module + ":create_app()"] = path
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
                func = node.value.func
                if getattr(func, "id", getattr(func, "attr", None)) == "Flask":
                    for target in node.targets:
                        if isinstance(target, ast.Name):
                            entries[module + ":" + target.id] = path
    return entries


LIMITS = ["--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
          "--pids-limit=80", "--memory=384m", "--cpus=1", "--user=65534:65534",
          "--log-driver=none", "--pull=never", "--env=HOME=/tmp",
          "--tmpfs", "/tmp:rw,nosuid,nodev,size=128m,mode=1777"]


@contextmanager
def removable_container():
    name = "yz-accept-" + uuid.uuid4().hex
    try:
        yield name
    finally:
        # A lost removal acknowledgement does not imply a failed execution.
        # The generated exact name cannot match another run. Never replay the body.
        for timeout in (25, 75):
            try:
                removal = docker("rm", "-f", "-v", name, check=False, timeout=timeout)
                if removal.returncode == 0:
                    break
            except ValueError as exc:
                if "超时" not in str(exc):
                    raise
            remaining = docker("ps", "-aq", "--filter", f"name=^/{name}$", capture=True, timeout=45)
            if not remaining.stdout.strip():
                break
        else:
            raise ValueError("隔离容器清理失败：" + name)


def engine_memory():
    """Read the daemon capacity, never the potentially different client host."""
    total = None
    try:
        result = docker("info", "--format", "{{.MemTotal}}", capture=True, check=False, timeout=10)
        raw = result.stdout.strip()
        if not result.returncode and re.fullmatch(rb"[1-9][0-9]{0,19}", raw):
            total = int(raw)
    except (OSError, ValueError, subprocess.TimeoutExpired):
        pass
    return total


def pytest_memory(total):
    """The worker also pays for its tmpfs, helpers and collected test objects."""
    # Use the daemon's capacity, not the client's. Reserve space for parallel
    # services and the guest OS. Preserve the previous allowance on small VMs
    # only when it still leaves at least a quarter for other processes.
    mib = total >> 20 if total is not None else None
    limit = 2750 if mib is None else min(6656, mib * 3 // 4, max(2750, mib * 55 // 100))
    if limit < 6:
        raise ValueError("Docker 内存不足以创建 pytest 隔离工作区")
    return {"engine_bytes": total, "memory_mib": limit, "tmpfs_mib": 1800}


def pytest_tasks(budget):
    """Share the worker memory budget across processes and threads.
    This is a simultaneous resource allowance, never a test count cutoff.
    """
    return max(256, budget["memory_mib"] // 2) if budget else 256


def production_webpack_memory():
    """Prefer a larger compiler allowance only on a sufficiently provisioned daemon."""
    total = engine_memory()
    # At 8.4 GiB and above, leave at least 1.9 GiB outside this worker.
    large = total is not None and total * 10 >= 84 * (1 << 30)
    return {"engine_bytes": total, "memory_mib": 6656 if large else 5000}


def stage_project(name, timeout):
    """A guest can hit transient host file pressure before any target process runs.

    Only retry an unambiguously failed file copy. The worker is new, /tmp is
    disposable and /source is read-only. Never retry a test or a submitted action.
    """
    import time

    if not re.fullmatch("yz-accept-[0-9a-f]{32}", name):
        raise ValueError("自测工作区不是本轮隔离实例")
    deadline = time.monotonic() + timeout
    backoff = (0.25, 1.0, 2.0)
    for attempt in range(len(backoff) + 1):
        left = deadline - time.monotonic()
        if left <= 0:
            raise ValueError("隔离工作区复制超时，未启动测试")
        result = docker("exec", name, "cp", "-R", "/source", "/tmp/project",
                        timeout=left, check=False)
        if result.returncode == 0:
            return
        errors = (getattr(result, "stderr", None) or b"").splitlines()
        if not errors or not all(line.startswith(b"cp: ") and line.endswith(
                (b": Too many open files in system", b": Too many open files")) for line in errors):
            raise ValueError("隔离工作区复制失败，未启动测试")
        if attempt == len(backoff):
            break
        # Remove only this unpublished copy. Repeating cp into an existing
        # directory would incorrectly create /tmp/project/source.
        remaining = deadline - time.monotonic()
        if remaining <= backoff[attempt]:
            break
        time.sleep(backoff[attempt])
        docker("exec", name, "rm", "-rf", "/tmp/project",
               timeout=min(25, remaining - backoff[attempt]))
    raise ValueError("隔离工作区文件句柄暂时耗尽，复制未完成，未启动测试")


@contextmanager
def workspace(source, image, *, compile_tools=False, pytest_events=None, go_compile=False, node_compile=False, long_tests=False, large_build=False, private_network=None, build_cache=None, watch_build=False, php_events=False, loopback=None, shared=(), webpack_budget=None, go_budget=None, pytest_budget=None, vitest_events=False):
    if pytest_budget is not None:
        if (type(pytest_budget) is not dict or pytest_budget or not (compile_tools and long_tests and pytest_events)
                or node_compile or go_compile or php_events or large_build or watch_build
                or loopback is not None or shared or build_cache is not None
                or go_budget is not None or webpack_budget is not None):
            raise ValueError("pytest 自测预算仅限原生 Python 测试工作区")
        pytest_budget.update(pytest_memory(engine_memory()))
    if go_budget is not None:
        from .go_budget import plan
        if (type(go_budget) is not dict or go_budget or not (compile_tools and go_compile and long_tests)
                or node_compile or pytest_events or php_events or large_build or watch_build
                or private_network is not None or shared or webpack_budget is not None or build_cache is not None):
            raise ValueError("Go 自测预算仅限隔离的原生测试工作区")
        go_budget.update(plan(engine_memory(), loopback is not None))
    if webpack_budget is not None:
        if (type(webpack_budget) is not dict or webpack_budget or
                not (compile_tools and node_compile and large_build and watch_build and long_tests)
                or go_compile or php_events or pytest_events or private_network is not None
                or loopback is not None or shared or build_cache is not None):
            raise ValueError("生产构建资源仅限独立离线 Webpack 工作区")
        webpack_budget.update(production_webpack_memory())
    with removable_container() as name:
        limits = LIMITS
        if compile_tools:
            replacements = {
                "--memory=384m": "--memory=1400m",
                "--cpus=1": "--cpus=2",
                "--pids-limit=80": "--pids-limit=220",
                "/tmp:rw,nosuid,nodev,size=128m,mode=1777": "/tmp:rw,exec,nosuid,nodev,size=960m,mode=1777",
            }
            if long_tests:
                replacements.update({"--memory=384m":"--memory=2750m","/tmp:rw,nosuid,nodev,size=128m,mode=1777":"/tmp:rw,exec,nosuid,nodev,size=1800m,mode=1777"})
            if node_compile:
                replacements.update({"--memory=384m":"--memory=3500m","/tmp:rw,nosuid,nodev,size=128m,mode=1777":"/tmp:rw,exec,nosuid,nodev,size=2000m,mode=1777"})
            if go_compile or large_build:
                replacements.update({"--memory=384m":"--memory=5000m","/tmp:rw,nosuid,nodev,size=128m,mode=1777":"/tmp:rw,exec,nosuid,nodev,size=3800m,mode=1777"})
            if pytest_budget:
                replacements["--memory=384m"] = f"--memory={pytest_budget['memory_mib']}m"
                replacements["/tmp:rw,nosuid,nodev,size=128m,mode=1777"] = (
                    f"/tmp:rw,exec,nosuid,nodev,size={pytest_budget['tmpfs_mib']}m,mode=1777"
                )
            if go_budget:
                replacements["--memory=384m"] = f"--memory={go_budget['memory_mib']}m"
                replacements["/tmp:rw,nosuid,nodev,size=128m,mode=1777"] = (
                    f"/tmp:rw,exec,nosuid,nodev,size={go_budget['tmpfs_mib']}m,mode=1777"
                )
            if webpack_budget:
                replacements["--memory=384m"] = "--memory=" + str(webpack_budget["memory_mib"]) + "m"
            limits = [replacements.get(arg, arg) for arg in LIMITS]
        if large_build:
            # Multi-locale bundles and source maps can exceed available tmpfs.
            # Use a private anonymous volume. Both --rm and the forced cleanup
            # remove the volume; never mount an external writable directory.
            limits = [arg for arg in limits if arg != "--tmpfs" and not arg.startswith("/tmp:")]
            limits.extend(["--mount", "type=volume,destination=/tmp"])
        extras = []
        if vitest_events:
            from ..settings import ROOT
            if not (long_tests and compile_tools) or pytest_events or php_events or go_compile:
                raise ValueError("前端进度仅适用于独立的测试执行器")
            events = ROOT / "scripts/fusion-runner/vitest-progress.mjs"
            if not events.is_file() or events.is_symlink():
                raise ValueError("前端测试进度组件缺失")
            extras.extend(["--mount", f"type=bind,source={events.resolve()},target=/runner/vitest-progress.mjs,readonly"])
        if pytest_events:
            # pytest fixtures can create temporary helper executables in this offline container.
            limits = [f"--pids-limit={pytest_tasks(pytest_budget)}" if arg.startswith("--pids-limit=") else
                      arg.replace("/tmp:rw,nosuid", "/tmp:rw,exec,nosuid") for arg in limits]
            extras = ["--mount", f"type=bind,source={pytest_events.resolve()},target=/runner/yz_subtests.py,readonly"]
        if watch_build and node_compile and large_build and compile_tools:
            from ..settings import ROOT
            workers = ROOT / "scripts/fusion-runner/build-workers.cjs"
            extras.extend(["--mount", f"type=bind,source={workers},target=/yz-build-workers.cjs,readonly"])
        if build_cache is not None:
            import tempfile
            from pathlib import Path
            if (not node_compile or private_network is not None or not compile_tools or pytest_events
                    or not re.fullmatch(r"yz-build-[a-zA-Z0-9_-]+", build_cache.name)
                    or build_cache.is_symlink() or not build_cache.is_dir()
                    or build_cache.resolve().parent != Path(tempfile.gettempdir()).resolve()
                    or "," in str(build_cache.resolve()) or any(p.is_symlink() for p in build_cache.rglob("*"))):
                raise ValueError("离线构建资源仅可在单独的构建容器内挂载")
            extras.extend(["--mount", f"type=bind,source={build_cache.resolve()},target=/yz-build-cache,readonly"])
        network = "--network=none"
        if shared and not loopback:
            raise ValueError("没有关联独立服务")
        if loopback is not None:
            if (not (node_compile or go_compile and not shared) or not compile_tools or private_network is not None
                    or not re.fullmatch("[a-f0-9]{64}", loopback)
                    or docker("inspect", "--format", "{{.Id}} {{.HostConfig.NetworkMode}} {{.State.Running}} {{.HostConfig.ReadonlyRootfs}}",
                              loopback, capture=True).stdout.decode().strip() != f"{loopback} none true true"):
                raise ValueError("原生自测仅允许连接当次独立服务的回环网络")
            network = "--network=container:" + loopback
            if shared:
                if any(not re.fullmatch(r"(?i)data|storage|var|uploads|media|public|cache|logs|runtime|tmp",d)
                       or (source/d).exists() or (source/d).is_symlink() for d in shared):
                    raise ValueError("共享测试目录与快照冲突")
                volume = docker("inspect","--format",'{{range .Mounts}}{{if and (eq .Type "volume") (eq .Destination "/var/tmp")}}{{.Name}}{{end}}{{end}}',
                                loopback, capture=True).stdout.decode().strip()
                if not re.fullmatch("[0-9a-f]{64}",volume):
                    raise ValueError("没有可核对的独立服务临时卷")
                extras.extend(["--mount", "type=volume,source="+volume+",destination=/var/tmp"])
        if private_network is not None:
            if not re.fullmatch("[a-f0-9]{64}", private_network) or docker(
                    "network", "inspect", "--format", "{{.Internal}}", private_network,
                    capture=True).stdout.strip() != b"true":
                raise ValueError("自测仅允许内部专用网络")
            network = "--network=" + private_network
        # An idle runner expires on its own, including after an abrupt host exit.
        if long_tests and (vitest_events or php_events or pytest_events or go_compile or (watch_build and node_compile)):
            # The runner can disappear with the host. Count only terminal PHPUnit
            # events inside the isolated guest. No event contents are exported.
            poll_php = (
                'events=/tmp/yz-php-events; '
                'if test -f "$events" && test ! -L "$events" && test ! -L /tmp/yz-progress; then '
                'LC_ALL=C grep -ac "^Test Finished (" "$events" > /tmp/yz-progress; fi; '
            ) if php_events else ""
            lifetime = ["/bin/sh", image, "-c",
                'last=0; migrated=0; idle=0; while test "$idle" -lt 900; do sleep 15; '
                + poll_php +
                'n=$(test -f /tmp/yz-progress && test ! -L /tmp/yz-progress && head -c 20 /tmp/yz-progress); '
                 'if test "$n" -gt "$last" 2>/dev/null; then idle=0; last=$n; else idle=$((idle+15)); fi; '
                'm=$(test -f /tmp/yz-migrations && test ! -L /tmp/yz-migrations && head -c 20 /tmp/yz-migrations); '
                'if test "$m" -gt "$migrated" 2>/dev/null; then idle=0; migrated=$m; fi; done' ]
        else:
            lifetime = ["/bin/sleep", image, "820" if long_tests else "650" if (go_compile or large_build) else "300" if compile_tools else "150"]
        docker("run", "--rm", "-d", "--name", name, network, *limits, *extras,
               "--mount", f"type=bind,source={source.resolve()},target=/source,readonly",
               "--entrypoint", *lifetime, timeout=150)
        # A bind mount backed by a VM or remote volume can need substantially
        # longer than Docker metadata commands even before collection starts.
        stage_project(name, timeout=180 if compile_tools else 75)
        for directory in shared:
            docker("exec", name, "ln", "-s", "/var/tmp/"+directory, "/tmp/project/"+directory)
        yield name


def native(source, plan):
    with workspace(source, plan["image"]) as name:
        result = docker("exec", "-e", "PYTEST_DISABLE_PLUGIN_AUTOLOAD=1", "-w", "/tmp/project",
                        name, "python", "-P", "-m", "pytest", "-q",
                        "-o", "pythonpath=.", "--junitxml=/tmp/result.xml", timeout=90, check=False)
        # A project owns its native report. Keep only numeric summary fields.
        parser = """import json, pathlib, xml.etree.ElementTree as ET
p = pathlib.Path('/tmp/result.xml')
assert p.is_file() and p.stat().st_size <= 2097152
root = ET.fromstring(p.read_bytes())
rows = list(root.iter('testcase'))
print(json.dumps({k: sum(row.find(k) is not None for row in rows) for k in ('failure','error','skipped')} | {'total':len(rows)}))
"""
        summary = docker("exec", name, "python", "-I", "-S", "-c", parser, capture=True, check=False)
        counts = json.loads(summary.stdout) if summary.returncode == 0 else {}
        return {"verdict":native_verdict(result.returncode, counts),
                "exit_code":result.returncode, "counts":counts}


def native_verdict(code, counts):
    if code == 1 and counts.get("failure"):
        return "fail"
    if code == 0 and counts.get("total") and not any(counts[k] for k in ("failure", "error", "skipped")):
        return "pass"
    return "blocked"


OBSERVER = """import hashlib,http.client,json,sys,time
deadline=time.monotonic()+16
while time.monotonic()<deadline:
    try:
        conn=http.client.HTTPConnection('127.0.0.1',8080,timeout=2)
        conn.request('GET',sys.argv[1])
        res=conn.getresponse()
        body=res.read(65537)
        if len(body)>65536: sys.exit(2)
        print(json.dumps({'status':res.status,'body_sha256':hashlib.sha256(body).hexdigest(),'body_bytes':len(body)}))
        break
    except ConnectionRefusedError:
        time.sleep(.2)
else: sys.exit(3)
"""


def observe(source, plan):
    with workspace(source, plan["image"]) as name:
        docker("exec", "-d", "-w", "/tmp/project", name, "python", "-P", "-m", "flask",
               "--app", plan["entry"], "run", "--no-reload", "--no-debugger", "--port=8080")
        with removable_container() as observer:
            result = docker("run", "--rm", "--name", observer, "--network", "container:" + name,
                            *LIMITS, "--entrypoint", "/usr/bin/timeout", plan["image"],
                            "-k", "1", "22", "python", "-I", "-S", "-c", OBSERVER,
                            plan["contract"]["path"], capture=True, check=False)
        if result.returncode == 2:
            raise ValueError("接口响应超过 64 KiB，无法完成正文核验")
        if result.returncode:
            raise ValueError("观察器未能读取接口，请检查 Flask 入口、依赖和测试数据")
        return json.loads(result.stdout)


def judge(observation, contract):
    expected = hashlib.sha256(contract["body"].encode()).hexdigest()
    same = observation["status"] == contract["status"] and observation["body_sha256"] == expected
    return "pass" if same else "fail"


def mutate(source, entry, contract):
    path = flask_entries(source)[entry]
    raw = path.read_bytes()
    encoding, _ = tokenize.detect_encoding(io.BytesIO(raw).readline)
    text = raw.decode(encoding)
    tree = ast.parse(text)
    route_path = contract["path"].split("?", 1)[0]

    def matching_route(decorator):
        return (
            isinstance(decorator, ast.Call)
            and isinstance(decorator.func, ast.Attribute)
            and decorator.func.attr in {"route", "get"}
            and len(decorator.args) == 1 and not decorator.keywords
            and isinstance(decorator.args[0], ast.Constant)
            and decorator.args[0].value == route_path
        )

    matches = [
        stmt.value for fn in ast.walk(tree) if isinstance(fn, ast.FunctionDef)
        and any(matching_route(d) for d in fn.decorator_list)
        for stmt in fn.body if isinstance(stmt, ast.Return)
        and isinstance(stmt.value, ast.Constant) and stmt.value.value == contract["body"]
    ]
    if len(matches) != 1:
        return None
    node = matches[0]
    body = contract["body"] + " [counterexample]"
    lines = text.encode("utf-8").splitlines(keepends=True)
    first, last = node.lineno - 1, node.end_lineno - 1
    lines[first:last+1] = [lines[first][:node.col_offset] + ascii(body).encode()
                         + lines[last][node.end_col_offset:]]
    modified = b"".join(lines).decode("utf-8").encode(encoding)
    ast.parse(modified)
    path.write_bytes(modified)
    return {"file":path.relative_to(source).as_posix(), "line":node.lineno,
            "operator":"replace_route_return_literal",
            "original_sha256":hashlib.sha256(raw).hexdigest(),
            "modified_sha256":hashlib.sha256(modified).hexdigest(),
            "mutant_body_sha256":hashlib.sha256(body.encode()).hexdigest()}


def challenge_state(observation, contract, change):
    if judge(observation, contract) == "pass":
        return "survived"
    if observation["status"] == contract["status"] and observation["body_sha256"] == change["mutant_body_sha256"]:
        return "detected"
    return "inconclusive"
