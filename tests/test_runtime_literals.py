import pytest

from yanzhen.acceptanything.configuration import django_storage
from yanzhen.acceptanything.runtime import port_hints, service_command


def test_only_final_image_ports(tmp_path):
    dockerfile = tmp_path / "Dockerfile"
    dockerfile.write_text(
        "FROM one\nEXPOSE 8989\nENV APP_PORT=9030\nFROM two\nEXPOSE ${APP_PORT}\n"
    )
    assert not port_hints(tmp_path)
    dockerfile.write_text(
        'FROM two\nENV APP_PORT=9030\nEXPOSE ${APP_PORT}/tcp $APP_PORT\nCMD ["serve"]'
    )
    assert port_hints(tmp_path) == [9030]
    assert service_command(tmp_path) == ["serve"]
    (tmp_path / "Containerfile").write_text('CMD ["server"]\nEXPOSE 8080')
    assert not service_command(tmp_path)
    assert port_hints(tmp_path) == [8080, 9030]


@pytest.mark.parametrize(
    "v", ["$(other)", "8081;echo hello", "80", "99999", "'$P'", "8081/udp", "8081a"]
)
def test_no_expression_or_shell_interpolation(tmp_path, v):
    (tmp_path / "Dockerfile").write_text(
        "ENV P=9000\nENV P=" + v + '\nEXPOSE $P\nCMD ["web","--danger"]'
    )
    assert not service_command(tmp_path)
    assert not port_hints(tmp_path)


def test_storage_requires_two_sources(tmp_path):
    directory = tmp_path / "cfg"
    directory.mkdir()
    main = directory / "base.py"
    main.write_text(
        "DATABASES={'default':{'ENGINE':env.str('DB_ENGINE'),'NAME':env.str('DB_NAME')}}"
    )
    assert not django_storage(tmp_path, "cfg.base")
    (directory / "test.py").write_text(
        "DATABASES={'default':{'ENGINE':'django.db.backends.sqlite3','NAME':'/real/path'}}"
    )
    assert django_storage(tmp_path, "cfg.base") == {
        "DB_ENGINE": "django.db.backends.sqlite3",
        "DB_NAME": "/tmp/acceptance.sqlite3",
    }
    for key in ("PATH", "DB_USER", "ALT_DB_NAME"):
        main.write_text(
            "DATABASES={'default':{'ENGINE':env.str('DB_ENGINE'),'NAME':env.str('"
            + key
            + "')}}"
        )
        assert not django_storage(tmp_path, "cfg.base")
    main.write_text(
        "DATABASES={'default':{'ENGINE':env.str('DB_ENGINE','postgres'),'NAME':env.str('DB_NAME')}}"
    )
    assert not django_storage(tmp_path, "cfg.base")


def test_native_profile_uses_only_unique_declared_local_database(tmp_path):
    from yanzhen.acceptanything.configuration import django_test_profile

    folder = tmp_path / ".github/workflows"
    folder.mkdir(parents=True)
    (tmp_path / "settings").mkdir()
    profile = tmp_path / "settings/testing.py"
    profile.write_text("DATABASES={'default':{'ENGINE':'django.db.backends.sqlite3'}}")
    ci = folder / "test.yaml"
    ci.write_text(
        "jobs:\n  check:\n    env: {DJANGO_SETTINGS_MODULE: settings.testing}\n    steps:\n      - run: python manage.py test\n"
    )
    assert django_test_profile(tmp_path)["module"] == "settings.testing"
    (tmp_path / "settings/other.py").write_text(profile.read_text())
    (folder / "second.yml").write_text(ci.read_text().replace("testing", "other"))
    assert not django_test_profile(tmp_path)
    (folder / "second.yml").unlink()
    profile.write_text(
        "DATABASES={'default':{'ENGINE':'django.db.backends.postgresql'}}"
    )
    assert not django_test_profile(tmp_path)
    profile.write_text("DATABASES={'default':{'ENGINE':'django.db.backends.sqlite3'}}")
    ci.write_text(
        ci.read_text().replace("python manage.py test", "python manage.py migrate")
    )
    assert not django_test_profile(tmp_path)
    raw = ci.read_text().replace("python manage.py migrate", "python manage.py test")
    ci.write_text("paths: &paths [one,two]\nsecond: *paths\n" + raw)
    assert django_test_profile(tmp_path)["module"] == "settings.testing"
    ci.write_text(
        raw.replace(
            "settings.testing",
            "settings.testing, DJANGO_SETTINGS_MODULE: settings.testing",
        )
    )
    assert not django_test_profile(tmp_path)
