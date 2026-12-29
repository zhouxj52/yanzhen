"""Summarize one documentation endpoint without journaling example values or URLs.

This tool checks identification and basic document shape. It never resolves
references, follows a server URL or authorizes requests to advertised operations.
"""

import hashlib
import re

import yaml

from .response_json import response_json
from .schema import digest

TOOL = "openapi-description/1"
PATH = re.compile(
    r"/(?:(?:[Aa][Pp][Ii](?:s|-docs)?|docs?|specs?|schemas?|swagger|openapi|"
    r"public|v[0-9]{1,3})/)*(?:openapi|swagger|spec|schema)\.(?:json|ya?ml)"
)
RELEASE = re.compile(r"3\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)")


class _Unsupported(ValueError):
    pass


class _Loader(yaml.SafeLoader):
    # OpenAPI maps use string keys. Do not silently lose a path or response
    # through duplicate keys, anchors, merge keys or YAML 1.1 type coercion.
    def compose_node(self, parent, index):
        event = self.peek_event()
        if isinstance(event, yaml.AliasEvent) or event.anchor or event.tag:
            raise _Unsupported
        return super().compose_node(parent, index)

    def construct_mapping(self, node, deep=False):
        out = {}
        for key, value in node.value:
            if not isinstance(key, yaml.ScalarNode) or key.value == "<<":
                raise _Unsupported
            if key.value in out:
                raise ValueError
            out[key.value] = self.construct_object(value, deep=deep)
        return out


def _projection(spec):
    if not isinstance(spec, dict) or "swagger" in spec:
        raise ValueError
    version, info, paths = spec.get("openapi"), spec.get("info"), spec.get("paths")
    if paths is None and ("webhooks" in spec or "components" in spec):
        raise _Unsupported
    if not (
        isinstance(version, str)
        and len(version) <= 32
        and RELEASE.fullmatch(version)
        and isinstance(info, dict)
        and all(
            isinstance(info.get(k), str) and info[k].strip()
            for k in ("title", "version")
        )
        and isinstance(paths, dict)
    ):
        raise ValueError
    routes = operations = responses = 0
    for url, item in paths.items():
        if url.startswith("x-"):
            continue
        if not url.startswith("/") or not isinstance(item, dict):
            raise ValueError
        routes += 1
        for key, operation in item.items():
            if key not in (
                "get",
                "post",
                "patch",
                "put",
                "delete",
                "options",
                "head",
                "trace",
            ):
                continue
            if not isinstance(operation, dict):
                raise TypeError
            declared = operation.get("responses")
            if not isinstance(declared, dict):
                raise _Unsupported
            observed = 0
            for code, response in declared.items():
                if code.startswith("x-"):
                    continue
                if not (
                    re.fullmatch(r"default|[1-5](?:[0-9]{2}|XX)", code)
                    and isinstance(response, dict)
                    and any(
                        isinstance(response.get(k), str) and response[k].strip()
                        for k in ("description", "$ref")
                    )
                ):
                    raise ValueError
                observed += 1
            if not observed:
                raise _Unsupported
            responses += observed
            operations += 1
    if not operations:
        # An API may legitimately be described with only components or webhooks.
        # Such a document needs a different check; do not call it a product bug.
        raise _Unsupported
    return {
        "version": version,
        "series": version.rsplit(".", 1)[0],
        "title_sha256": digest(info["title"]),
        "api_version_sha256": digest(info["version"]),
        "routes": routes,
        "operations": operations,
        "responses": responses,
    }


def summarize(raw, media, path, status, action):
    """Never propagate parser messages, which can contain pieces of the response."""
    raw = bytes(raw)
    media = media.partition(";")[0].strip().lower()
    expected = "json" if path.endswith(".json") else "yaml"
    if media in ("application/json", "application/vnd.oai.openapi+json"):
        kind = "json"
    elif media in (
        "application/yaml",
        "application/x-yaml",
        "text/yaml",
        "text/x-yaml",
        "application/vnd.oai.openapi+yaml",
    ):
        kind = "yaml"
    elif media == "text/plain":
        kind = "plain"
    else:
        kind = "other"
    proof = {
        "bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "media": kind,
        "format": expected,
        "state": "http",
    }
    if status == 200:
        if kind not in (expected, "plain"):
            proof["state"] = "media"
        else:
            try:
                text = raw.decode("utf-8-sig")
                if expected == "json" or text.lstrip().startswith(("{", "[")):
                    spec = response_json(text)
                else:
                    spec = yaml.load(text, Loader=_Loader)
                proof.update(_projection(spec), state="observed")
            except (_Unsupported, RecursionError):
                proof["state"] = "unsupported"
            except (
                ValueError,
                TypeError,
                yaml.YAMLError,
                OverflowError,
                AttributeError,
            ):
                proof["state"] = "invalid"
    return dict(**proof, binding=digest([TOOL, action, path, status, proof]))
