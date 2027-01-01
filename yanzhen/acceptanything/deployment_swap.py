"""Swap disposable leases only after the replacement has been verified."""


def adopt(sb, fresh, *, reason=None):
    """Preserve state owners, including the journal that Job.progress writes concurrently."""
    info, project, issues = sb.info, sb.project, sb.issues
    retired = {
        k: info[k]
        for k in (
            "state",
            "ready",
            "services",
            "site_binding",
            "readiness_history",
            "startup",
            "fallback_probes",
            "attempts",
            "warnings",
        )
        if k in info
    }
    retired["issues"] = list(issues)
    if reason:
        retired["reason"] = reason
    updated = dict(fresh.info)
    for key in ("static_builds", "recovery", "attempts", "git_links", "inferred_apps"):
        if key in info:
            updated[key] = info[key]
    updated["dependencies"] = [*info["dependencies"], *updated["dependencies"]]
    # Generic entry retries may already have relinquished one or more leases.
    # Keep every receipt. Only the final released application is a build swap.
    updated["retired_deployments"] = [
        *info.get("retired_deployments", []),
        *updated.get("retired_deployments", []),
        retired,
    ]
    slots = vars(sb).copy()
    previous = object.__new__(type(sb))
    previous.__dict__ = slots
    # close() clears its own session jars. Never keep a previous identity on the replacement.
    previous.info = dict(info)
    previous.project = dict(project)
    previous.issues = list(issues)
    sb.__dict__ = {**vars(fresh), "info": info, "project": project, "issues": issues}
    info.clear()
    info.update(updated)
    project.clear()
    project.update(fresh.project)
    issues[:] = fresh.issues if not reason else [*issues, *fresh.issues]
    try:
        cleanup = previous.close()
    except Exception as exc:  # noqa: BLE001 - keep new lease and record retirement error
        cleanup = [type(exc).__name__]
    retired["cleanup"] = "incomplete" if cleanup else "clean"
    if cleanup:
        issues.append("原实例退役不完整")
