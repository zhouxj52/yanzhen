"""Bring up an explicitly declared HTTP peer inside the disposable PHPUnit container."""

import hashlib
import re
from pathlib import Path


# BEGIN PHP TEST PEER
def php_test_peer(source, suite):
    """Read CI declarations as data. No CI command or environment is replayed."""
    import shlex
    import xml.etree.ElementTree as tree
    from urllib.parse import urlsplit

    root = Path(source)

    def regular(name):
        if not re.fullmatch(r"[a-zA-Z0-9_.-]+(?:/[a-zA-Z0-9_.-]+)*", name):
            return False
        p = root / name
        return (".." not in name.split("/") and not p.is_symlink()
                and p.resolve() == root.resolve() / name and p.is_file())

    if not regular(suite):
        return None
    raw = (root / suite).read_bytes()
    if b"<!DOCTYPE" in raw.upper() or b"<!ENTITY" in raw.upper() or b"\0" in raw:
        return None
    try:
        xml = tree.fromstring(raw)
    except tree.ParseError:
        return None
    ports = set()
    for item in xml.findall("./php/*"):
        if item.tag not in {"const", "env", "server"}:
            continue
        url = item.get("value", "")
        if not re.fullmatch(r"http://(?:127\.0\.0\.1|localhost)(?::[0-9]+)?(?:/[^?#\s]*)?", url):
            continue
        try:
            value = urlsplit(url).port
        except ValueError:
            return None
        ports.add(80 if value is None else value)
    if len(ports) != 1 or not min(ports):
        return None
    port = next(iter(ports))
    paths = [n for n in ("public", "web", "htdocs", "webroot", "www", ".")
             if regular(str(Path(n) / "index.php"))]
    if len(paths) != 1:
        return None
    entry = paths[0]
    options = {}
    for file in sorted((root / ".github/workflows").glob("*.y*ml")):
        rel = file.relative_to(root).as_posix()
        if file.suffix not in {".yaml", ".yml"} or not regular(rel):
            continue
        data = file.read_bytes()
        job = None
        run = None
        for pos, line in enumerate(data.decode(errors="replace").splitlines(), 1):
            if re.fullmatch(r"  [\w.-]+:\s*", line):
                job, run, target, copies, unknown = pos, None, None, [], False
                continue
            if job is None or not line.strip() or line.strip().startswith("#"):
                continue
            level = len(line) - len(line.lstrip(" "))
            if level <= 2:
                job = None
                continue
            cmd = line.strip()
            if run is not None and level <= run:
                run = None
            if run is None:
                start = re.fullmatch(r"(?:-\s+)?run:\s*(.+)", cmd)
                if not start:
                    continue
                cmd = start[1]
                if cmd in {"|", "|-"}:
                    run = level
                    continue
            try:
                args = shlex.split(cmd)
            except ValueError:
                continue
            if args[:1] == ["sudo"]:
                args = args[1:]
            if len(args) == 4 and args[:2] in (["cp", "-R"], ["cp", "-r"]):
                if args[2] in {"$GITHUB_WORKSPACE", "."} and re.fullmatch(r"/(?:[a-zA-Z0-9_-]+/)+[a-zA-Z0-9_-]+/?", args[3]):
                    if target is not None:
                        unknown = True
                    target = args[3].rstrip("/")
            if target and len(args) == 3 and args[0] == "cp" and args[2].startswith(target + "/"):
                src, dest = args[1].removeprefix("./"), args[2][len(target)+1:]
                if (not regular(src) or not re.fullmatch(r"[\w.-]+\.(?:php|ini|json|ya?ml)", dest)
                        or (root / dest).exists() or (root / dest).is_symlink()
                        or any(row["dest"] == dest for row in copies)):
                    unknown = True
                else:
                    copies.append(dict(src=src, dest=dest,
                                       sha256=hashlib.sha256((root / src).read_bytes()).hexdigest()))
            if (target and not unknown and len(args) == 3
                    and args[0].removeprefix("./") in {"vendor/bin/phpunit", "phpunit"}
                    and args[1] in {"-c", "--configuration"} and args[2].removeprefix("./") == suite):
                options[(entry, tuple((v["src"], v["dest"]) for v in copies))] = dict(
                    protocol="php-test-peer/v1", suite=suite, suite_hash=hashlib.sha256(raw).hexdigest(),
                    workflow=rel, workflow_hash=hashlib.sha256(data).hexdigest(),
                    job=job, line=pos, port=port, root=entry, overlays=list(copies))
    return next(iter(options.values())) if len(options) == 1 else None
# END PHP TEST PEER


def launch(docker, container, spec):
    """Use fixed arguments, a fresh copy, and an isolated loopback interface."""
    flags = ("exec", "-w", "/tmp/project", container)
    docker(*flags, "cp", "-R", "/tmp/project", "/tmp/yz-peer", timeout=90)
    for row in spec["overlays"]:
        docker(*flags, "cp", "--", "/tmp/project/" + row["src"], "/tmp/yz-peer/" + row["dest"])
    addr = "127.0.0.1:" + str(spec["port"])
    # The caller provides an ephemeral container without an outside network.
    docker("exec", "-d", "-w", "/tmp/yz-peer", container, "php", "-S", addr, "-t", spec["root"])
    probe = (
        'for($i=0;$i<100;$i++){ $s=@stream_socket_client("tcp://".$argv[1],$e,$m,0.2);'
        'if($s){fclose($s);echo "listening";exit(0);} usleep(50000);} exit(1);'
    )
    result = docker(*flags, "php", "-r", probe, addr, capture=True, check=False, timeout=30)
    if result.returncode or result.stdout != b"listening":
        raise ValueError("隔离容器内的测试 HTTP 服务未监听配置端口")
    return dict(command=["php", "-S", addr, "-t", spec["root"]], exit_code=0,
                record=spec, ready=hashlib.sha256(result.stdout).hexdigest())
