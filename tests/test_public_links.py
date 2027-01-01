"""A public tree can carry internal links, never an instruction to follow host paths."""

import os
import runpy
import subprocess
from copy import deepcopy
from pathlib import Path

import pytest

from yanzhen import store
from yanzhen.acceptanything import git_links as links
from yanzhen.acceptanything import restoration, revision
from yanzhen.verifyagent import projects, source_flow

review = runpy.run_path("skills/yanzhen-acceptance-review/scripts/review_fusion.py")


def git(root, *args, data=None):
    return subprocess.run(
        ["git", *args],
        cwd=root,
        check=True,
        capture_output=True,
        input=data,
        env={
            "PATH": os.environ["PATH"],
            "HOME": str(root.parent),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
        },
    ).stdout


def prepare(root):
    root.mkdir()
    git(root, "init", "-q", "--template=")
    for n in [
        "lib/example.md",
        "lib/extra/x.txt",
        "readme.md",
        "files/a",
        "more/.env",
        "more/plain",
    ]:
        f = root / n
        f.parent.mkdir(exist_ok=True, parents=True)
        f.write_text("demo")
    for name, target in [
        ("linked.md", "readme.md"),
        ("more/link", "../lib"),
        ("bad", "/tmp"),
        ("hidden", "more/.env"),
        ("outside", "../unavailable"),
        ("part", "more"),
        ("nest", "linked.md"),
        ("lib_alias", "lib/../lib"),
        ("loop", "loop"),
        ("files/tree", ".."),
        ("path/.env", "readme.md"),
        ("assets/lib", "../lib/extra/x.txt"),
        ("bad-dir", "files"),
        ("subst", "lib/absent"),
        ("dupe", "lib/extra/../../.git"),
    ]:
        p = root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.symlink_to(target)
    git(root, "add", "-f", ".")
    git(
        root,
        "-c",
        "user.name=test",
        "-c",
        "user.email=test@example.invalid",
        "-c",
        "commit.gpgsign=false",
        "commit",
        "-q",
        "-m",
        "test",
    )
    return git(root, "ls-tree", "-rz", "HEAD").decode()


@pytest.fixture
def public(monkeypatch, tmp_path):
    root = tmp_path / "checkout"
    tree = prepare(root)
    monkeypatch.setattr(store, "ARTIFACTS", tmp_path / "vault")
    files = projects.directory_files(str(root), allowed_roots=[root], bounded=False)
    assert not restoration.inventory(root, tree, files, False).get("internal_links")
    inputs = restoration.inventory(root, tree, files, True)
    assert [r["path"] for r in inputs["internal_links"]] == [
        "assets/lib",
        "linked.md",
        "more/link",
    ]
    assert len(inputs["omitted"]) + len(files) == inputs["git_entries"]
    desc = {
        "anonymous": True,
        "inputs": inputs,
        "commit": git(root, "rev-parse", "HEAD").decode().strip(),
        "committed_at": int(git(root, "show", "-s", "--format=%ct", "HEAD")),
    }
    s = projects.save_project(files, "git", desc)
    trees = sorted(
        {
            r.split(b"\t")[0].split()[-1]
            for r in git(root, "ls-tree", "-rdz", "HEAD").split(b"\0")
            if r
        }
    )
    s["revision"] = revision.capture(
        s,
        desc,
        git(root, "cat-file", "commit", "HEAD"),
        git(root, "cat-file", "tree", "HEAD^{tree}"),
        git(root, "cat-file", "--batch", data=b"\n".join(trees) + b"\n"),
    )
    dest = tmp_path / "exec"
    dest.mkdir()
    source_flow.copy_snapshot(
        {"project": s["id"], "source_sha256": s["source_sha256"]}, dest
    )
    return s, dest


def test_end_to_end(public):
    s, dest = public
    manifest = source_flow.read_snapshot(s["id"])[1]
    result = links.stage(s, dest)
    assert result == review["verify_git_links"](s, manifest)
    assert (dest / "linked.md").is_symlink() and (
        dest / "more/link/example.md"
    ).read_text() == "demo"
    assert os.readlink(dest / "assets/lib") == "../lib/extra/x.txt"
    with pytest.raises(ValueError):
        links.stage(s, dest)
    saved = projects.folder(s["id"]) / "source"
    with pytest.raises(ValueError):
        links.stage(s, saved)
    assert not any(f.is_symlink() for f in saved.rglob("*"))
    env = {"environment": "isolated", "git_links": result}
    tasks = [
        {"id": "native-test", "report": {"git_links": result}, "state": "completed"}
    ]
    review["verify_link_installations"](s, env, tasks)
    with pytest.raises(ValueError):
        review["verify_link_installations"](
            s, dict(env, git_links=dict(result, restored=[])), tasks
        )
    with pytest.raises(ValueError):
        review["verify_link_installations"](s, env, [dict(tasks[0], report={})])


@pytest.mark.parametrize(
    "bad",
    [
        "target",
        "name",
        "oid",
        "raw",
        "content",
        "members",
        "anonymous",
        "omitted",
        "revision",
    ],
)
def test_forged_receipt(public, bad):
    orig, dest = public
    s = deepcopy(orig)
    p = s["provenance"]
    item = p["inputs"]["internal_links"][0]
    if bad in ("oid", "raw", "target", "content", "members"):
        item[bad] = "altered"
    if bad == "name":
        item["path"] = "a"
    if bad == "anonymous":
        p["anonymous"] = False
    if bad == "omitted":
        p["inputs"]["omitted"].pop()
    if bad == "revision":
        s["revision"]["commit"] = "a" * 40
    with pytest.raises(ValueError):
        links.stage(s, dest)
    assert not any(f.is_symlink() for f in dest.rglob("*"))
    with pytest.raises(ValueError):
        review["verify_git_links"](s, source_flow.read_snapshot(s["id"])[1])


@pytest.mark.parametrize(
    "mode",
    [
        "missing",
        "changed",
        "extra",
        "host",
        "conflict",
        "commit",
        "directory",
        "parent",
        "rollback",
    ],
)
def test_drift_never_leaves_partial_link(public, mode, tmp_path, monkeypatch):
    s, dest = public
    file = dest / "lib/example.md"
    if mode == "missing":
        file.unlink()
    if mode == "changed":
        file.write_text("changed")
    if mode == "extra":
        (file.parent / "foo").write_text("extra")
    if mode == "host":
        file.unlink()
        file.symlink_to(dest / "readme.md")
    if mode == "conflict":
        (dest / "linked.md").write_text("foreign")
    if mode == "parent":
        (dest / "assets").symlink_to(tmp_path)
    if mode == "commit":
        (projects.folder(s["id"]) / "revision").write_bytes(b"bad")
    if mode == "directory":
        (projects.folder(s["id"]) / "directories").write_bytes(b"bad")
    if mode == "rollback":
        original = Path.symlink_to

        def fail(p, *args, **kwargs):
            if p.name == "link":
                raise OSError
            original(p, *args, **kwargs)

        monkeypatch.setattr(Path, "symlink_to", fail)
    with pytest.raises((ValueError, OSError)):
        links.stage(s, dest)
    assert all(
        not (dest / i["path"]).is_symlink()
        for i in s["provenance"]["inputs"]["internal_links"]
    )
    assert not (tmp_path / "lib").exists()
    if mode == "conflict":
        assert (dest / "linked.md").read_text() == "foreign"


@pytest.mark.parametrize(
    "target",
    [
        "/etc",
        "../../escape",
        "..",
        "C:/q",
        "/",
        "file\x00",
        "bad\n",
        r"folder\other",
        "lib//file",
        "lib/../file",
        ".GiT/objects",
        ".env.x",
        "file.zip",
        "./.ssh/hello",
        "pkg/node_modules/a",
        ".",
        "../folder",
    ],
)
def test_excluded_target(target):
    for check in [links.link_target, review["link_target"]]:
        with pytest.raises(ValueError):
            check("folder/link", target)


def test_no_oid_alias(public):
    s, _ = public
    rows = deepcopy(s["provenance"]["inputs"]["internal_links"])
    rows[0]["oid"] = links.link_blob("nonexistent")
    with pytest.raises(ValueError):
        revision.validate_links(s, rows)


def test_same_rules():
    def part(f):
        return (
            Path(f)
            .read_text()
            .split("# BEGIN GIT LINK CHECKS", 1)[1]
            .split("# END GIT LINK CHECKS", 1)[0]
        )

    assert part(links.__file__) == part(
        "skills/yanzhen-acceptance-review/scripts/review_fusion.py"
    )
