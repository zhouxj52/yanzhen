import hashlib
import shlex
import subprocess
import sys

import pytest
from yanzhen.acceptanything import django_recovery as dj, source_wheels as wheels
from yanzhen.acceptanything.runtime import diagnostic


def test_storage_resolves_local_helpers_without_import(tmp_path):
    cfg = tmp_path / "cfg"
    cfg.mkdir()
    (cfg / "settings.py").write_text(
        "from . import storage\n"
        "STATIC_ROOT = storage.get_root()\n"
        "SITE_URL = get_setting('SITE_URL', None)\n"
        "MEDIA_ROOT = get_setting('SVC_MEDIA_ROOT', None)\n"
    )
    (cfg / "storage.py").write_text(
        "raise RuntimeError()\ndef get_root():\n return get_setting('SVC_STATIC_ROOT')\n"
        "def required():\n v = os.getenv('APP_BACKUP_DIR')\n if not v: raise FileNotFoundError('APP_BACKUP_DIR missing')\n"
        "def optional():\n return os.getenv('NOT_USED_DATA_DIR')\n"
    )
    assert dj.temporary_paths(tmp_path, "cfg.settings") == {
        "SVC_STATIC_ROOT": "/tmp/acceptance-static_root",
        "APP_BACKUP_DIR": "/tmp/acceptance-backup_dir",
        "SVC_MEDIA_ROOT": "/tmp/acceptance-media_root",
    }
    assert dj.site_variable(tmp_path, "cfg.settings") == "SITE_URL"
    assert dj.LoopbackURL().render("secret", 8000, 12000) == "http://127.0.0.1:12000\n"
    with pytest.raises(ValueError):
        dj.LoopbackURL().render("", 8000, "123")
    (cfg / "settings.py").write_text("SITE_URL=get_setting('APP_SITE_URL;script')\n")
    assert dj.site_variable(tmp_path, "cfg.settings") is None


def test_uv_source_is_exact_and_lock_bound(tmp_path, monkeypatch):
    row = b"cause: Because some-dist==1.4 has no usable wheels and you require ..."
    reason = diagnostic(row)
    assert reason == "缺少可安装发行包 some-dist==1.4"
    assert "摘要" in diagnostic(b"error: Hash mismatch for package")
    (tmp_path / "requirements.txt").write_text(
        "Some_Dist==1.4 --hash=sha256:" + "b" * 64 + "\n"
    )
    (option,) = wheels.missing(tmp_path, [{"reason": reason}])
    assert option["allowed_hashes"] == ["sha256:" + "b" * 64]
    assert not wheels.missing(tmp_path, [{"reason": reason.replace("1.4", "1.5")}])

    class Fake:
        def __init__(self, **kw):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            pass

        def get(self, url):
            assert url.startswith("https://pypi.org/pypi/")
            return self

        def raise_for_status(self):
            return self

        def json(self):
            return {
                "info": {"name": "some-dist", "version": "1.4"},
                "urls": [
                    {
                        "url": "https://files.pythonhosted.org/packages/s/some-dist-1.4.tar.gz",
                        "filename": "some-dist-1.4.tar.gz",
                        "packagetype": "sdist",
                        "digests": {"sha256": "c" * 64},
                    }
                ],
            }

    monkeypatch.setattr(wheels.httpx, "Client", Fake)
    with pytest.raises(ValueError, match="仓库锁定摘要"):
        wheels.archive(
            {"requirements.txt": (tmp_path / "requirements.txt").read_bytes()},
            option["requirement"],
            [],
        )


@pytest.mark.parametrize(
    "filename",
    [
        "probe-1.0-py3-none-any.whl",
        "probe-2.0-py3-none-any.whl",
        "other-1.0-py3-none-any.whl",
    ],
)
def test_wheel_receipt_does_not_weaken_other_pins(tmp_path, filename):
    directory = tmp_path / "wheels"
    directory.mkdir()
    (directory / filename).write_bytes(b"fixture")
    lock = tmp_path / "requirements.txt"
    other = "other==2 --hash=sha256:" + "c" * 64
    lock.write_text("probe==1.0 --hash=sha256:" + "a" * 64 + "\n" + other + "\n")
    line = (
        wheels.checked_wheels(b"COPY requirements.txt ./", ["probe==1.0"])
        .decode()
        .splitlines()[-1]
    )
    assert line.startswith("RUN --network=none ")
    args = shlex.split(line.replace("/wheels", str(directory)))
    proc = subprocess.run(
        [sys.executable, *args[3:]], cwd=tmp_path, capture_output=True
    )
    if filename.startswith("probe-1.0"):
        assert proc.returncode == 0, proc.stderr
        assert hashlib.sha256(b"fixture").hexdigest() in lock.read_text()
    else:
        assert proc.returncode != 0
    assert lock.read_text().splitlines()[1] == other


def test_full_test_lock_is_distinct_from_runtime(tmp_path):
    (tmp_path / "requirements.txt").write_text(
        "demo==1.0 --hash=sha256:" + "a" * 64 + "\n"
    )
    (tmp_path / "requirements-dev.txt").write_text(
        "-r requirements.txt\npytest==9.0 --hash=sha256:" + "b" * 64 + "\n"
    )
    issue = [{"reason": "缺少可安装发行包 demo==1.0"}]
    (test,) = wheels.missing(tmp_path, issue, runtime=False)
    (runtime,) = wheels.missing(tmp_path, issue)
    assert test["profile"] == "full"
    assert test["manifest"] != runtime["manifest"]
    assert test["allowed_hashes"] == runtime["allowed_hashes"]
    (tmp_path / "requirements-dev.txt").unlink()
    assert wheels.missing(tmp_path, issue, runtime=False) == []


@pytest.mark.parametrize(
    "series", [(0, 2, 3, 4, 5), (0, 2, None, 2, 2), (0, 2, 1, 2, 1)]
)
def test_large_suite_uses_only_new_progress_as_heartbeat(monkeypatch, series):
    import subprocess
    from yanzhen.acceptanything import native_progress as heartbeat

    class Process:
        n = 0

        def wait(self, timeout):
            if self.n < len(series):
                self.n += 1
                raise subprocess.TimeoutExpired("docker", timeout)

    proc = Process()
    from types import SimpleNamespace

    monkeypatch.setattr(
        heartbeat, "time", SimpleNamespace(monotonic=lambda: proc.n * 10)
    )
    monkeypatch.setattr(heartbeat, "completed", lambda _: series[proc.n - 1])
    if series[-1] == 5:
        assert heartbeat.supervise(proc, "app", idle=30, interval=10) is proc
    else:
        with pytest.raises(subprocess.TimeoutExpired) as e:
            heartbeat.supervise(proc, "app", idle=30, interval=10)
        assert e.value.completed_tests == 2 and e.value.elapsed == 50
