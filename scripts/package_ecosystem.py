"""Build independently installable, deterministic packages from an explicit file list."""

import argparse
import hashlib
import json
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FILES = {
    "integrations/environment-plugin": (
        "plugin.yaml",
        "environment-plugin/manifest.json",
        "environment-plugin/tools/environment.py",
        "environment-plugin/README.md",
        "environment-plugin/examples/run.py",
    ),
    "skills/yanzhen-business-acceptance": ("SKILL.md", "scripts/acceptance.py"),
    "skills/yanzhen-acceptance-review": (
        "SKILL.md",
        "references/usage.md",
        "assets/fixture-before.json",
        "assets/fixture-after.json",
        "scripts/review.py",
        "scripts/review_evidence.py",
        "scripts/review_fusion.py",
    ),
    "skills/yanzhen-acceptance-swarm": (
        "SKILL.md",
        "dependencies.yaml",
        "roles/scope.md",
        "roles/evidence.md",
        "workflow.md",
        "bind.md",
        "scripts/reconcile.py",
        "scripts/workflow.py",
    ),
}


def build(output: Path):
    output.mkdir(exist_ok=False, parents=True)
    manifest = {}
    mcp = "integrations/acceptance-mcp"
    sources = {
        name: {key: ROOT / name / key for key in keys} for name, keys in FILES.items()
    }
    sources[mcp] = {
        "server.py": ROOT / mcp / "server.py",
        "README.md": ROOT / mcp / "README.md",
    }
    # Freeze the offline review modules with both clients. Never load Python
    # dependencies from the supplied proof ZIP or a target repository.
    for module in ("native_trace.py","native_proof.py", "followup_proof.py", "harness_fixtures.py", "harness_inputs.py", "harness_scope.py", "harness_goals.py", "harness_proof.py", "harness_predicates.py", "harness_witness.py", "harness_setup.py", "harness_normalize.py", "harness_support.py", "harness_rejection.py"):
        sources["skills/yanzhen-acceptance-review"]["scripts/_journey_review/" + module] = (
            ROOT / "yanzhen" / "acceptanything" / module
        )
    for name, entries in sources.items():
        if name.startswith("skills/"):
            sources[mcp].update({name + "/" + k: path for k, path in entries.items()})
    for name, entries in sources.items():
        base = ROOT / name
        package = output / (base.name + ".zip")
        with zipfile.ZipFile(package, "x") as archive:
            for entry in sorted(entries):
                path = entries[entry]
                if path.resolve() != path or not path.is_file():
                    raise ValueError("Missing asset or symlink: " + entry)
                info = zipfile.ZipInfo(base.name + "/" + entry)
                info.create_system = 3
                info.external_attr = 0o100644 << 16
                archive.writestr(
                    info, path.read_bytes(), compress_type=zipfile.ZIP_DEFLATED
                )
        with zipfile.ZipFile(package) as archive:
            if archive.testzip() or len(archive.infolist()) != len(entries):
                raise ValueError("Incomplete package " + package.name)
        manifest[package.name] = hashlib.sha256(package.read_bytes()).hexdigest()
    (output / "SHA256SUMS").write_text(
        "".join(f"{sha}  {name}\n" for name, sha in manifest.items()), encoding="ascii"
    )
    return manifest


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path, help="New output directory")
    print(json.dumps(build(parser.parse_args().destination), indent=2))
