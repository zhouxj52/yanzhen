"""Read-only deployment tools, scoped to the imported root and managed containers."""

from ..verifyagent.schema import digest
from .formats import require


def probes(sb):
    # IDs and opaque digests only. Never grant shell or path access.
    options = ["manifests"]
    if sb.services:
        options.append("processes")
    return [
        {"kind": "inspect", "topic": topic, "snapshot": sb.info["snapshot"]}
        for topic in options
    ]


def observe(sb, option):
    require(option in probes(sb), "观察范围已变化")
    if option["topic"] == "manifests":
        from .triage import inventory

        facts = inventory(sb)
        # inventory() can include runtime data, which belongs in a separate receipt.
        facts = {
            k: v
            for k, v in facts.items()
            if k
            in {
                "manifests",
                "manager",
                "constraint",
                "dependencies",
                "resolved_packages",
            }
        }
        exact = {
            "package.json",
            "composer.json",
            "pyproject.toml",
            "requirements.txt",
            "go.mod",
            "manage.py",
            "Dockerfile",
            "bun.lock",
            "pnpm-lock.yaml",
            "yarn.lock",
            "compose.yml",
            "compose.yaml",
            "docker-compose.yml",
        }
        counts = {}
        for file in sb.root.rglob("*"):
            if file.name in exact and not file.is_symlink() and file.is_file():
                counts[file.name] = counts.get(file.name, 0) + 1
        facts["file_counts"] = counts
    else:
        from .recovery import listener_evidence

        facts = dict(
            processes=sb.liveness(),
            diagnostics=sb.diagnostics(),
            listener=listener_evidence(sb),
        )
    return dict(topic=option["topic"], facts=facts, digest=digest([option, facts]))
