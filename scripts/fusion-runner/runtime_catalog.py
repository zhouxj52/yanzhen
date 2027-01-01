"""Export structural hints from DRF **inside** an offline, disposable Django test service.

No business expectations, user-provided values, defaults, choices from database
rows, source code or cookies belong in this catalog. Treat its output as untrusted.
"""

import re

FIELD = re.compile(r"[a-zA-Z][a-zA-Z0-9_]*")
ENUM = re.compile(r"[\w][\w -]*")


def scalar(value):
    if type(value) is int or isinstance(value, str) and ENUM.fullmatch(value):
        return value


def resource(model):
    info = getattr(model, "_meta", None)
    label = getattr(info, "label_lower", None)
    if isinstance(label, str) and re.fullmatch(r"[a-zA-Z_]\w*\.[a-zA-Z_]\w*", label):
        return label


def fields(serializer):
    output = {}
    for key, field in serializer.fields.items():
        if field.read_only or not FIELD.fullmatch(key):
            continue
        spec = dict(kind=type(field).__name__, required=bool(field.required))
        if spec["kind"] in ("CharField", "SlugField"):
            spec.update(minimum=field.min_length, maximum=field.max_length)
        if spec["kind"] == "PrimaryKeyRelatedField":
            related = resource(getattr(getattr(field, "queryset", None), "model", None))
            if related:
                spec.update(relation=related)
        if spec["kind"] == "ChoiceField":
            spec.update(choices=[v for v in field.choices if scalar(v) is not None])
        output[key] = spec
    return output


def describe(pattern):
    from rest_framework.mixins import CreateModelMixin

    callback = pattern.callback
    view = getattr(callback, "cls", None)
    if not isinstance(view, type) or not issubclass(view, CreateModelMixin):
        return
    if hasattr(callback, "actions") and callback.actions.get("post") != "create":
        return
    declared = getattr(view, "serializer_class", None)
    if not declared:
        return
    serializer = declared()
    variants = getattr(serializer, "resource_type_model_mapping", {})
    if variants and FIELD.fullmatch(str(serializer.resource_type_field_name)):
        return [
            dict(
                discriminator=serializer.resource_type_field_name,
                value=key,
                fields=fields(serializer.model_serializer_mapping[model]),
                entity=resource(model),
            )
            for key, model in variants.items()
            if isinstance(key, str) and ENUM.fullmatch(key)
        ]
    return [
        dict(
            fields=fields(serializer),
            entity=resource(getattr(getattr(serializer, "Meta", None), "model", None)),
        )
    ]


def collect(patterns):
    from django.urls import URLResolver

    catalog = {}

    def walk(items, prefix, seen):
        for pattern in items:
            path = prefix + str(pattern.pattern)
            try:
                if isinstance(pattern, URLResolver):
                    if id(pattern) not in seen:
                        walk(pattern.url_patterns, path, seen | {id(pattern)})
                elif re.fullmatch(
                    r"(?:[a-zA-Z0-9_-]+|<int:[\w]+>)(?:/(?:[a-zA-Z0-9_-]+|<int:[\w]+>))*/?",
                    path,
                ):
                    options = describe(pattern)
                    if options:
                        catalog[path] = options
            except Exception:
                continue  # Dynamic serializers need a live request, use OPTIONS instead.

    walk(patterns, "", set())
    return catalog
