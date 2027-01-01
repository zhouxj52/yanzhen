"""Late binding for reviewed URL segments and exact table cells only."""

import re

from .pointers import json_pointer

REFERENCE = re.compile(r"\{\{([a-zA-Z0-9_-]{1,60}):(/[a-zA-Z0-9_~/-]+)\}\}")


def references(text):
    text = text or ""
    remainder = REFERENCE.sub("", text)
    if "{{" in remainder or "}}" in remainder:
        raise ValueError("无效的上游响应字段引用")
    return REFERENCE.findall(text)


def exports_id(action, pointer):
    return (
        pointer == "/id"
        and action.get("value") == "share_id"
        and (
            action["kind"] == "reload"
            or (action["kind"] == "http_request" and action.get("method") == "POST")
        )
    )


def materialize(text, trace, contract, actor):
    references(text)

    def resolve(match):
        ref, pointer = match.groups()
        rows = [
            r
            for r in trace
            if r["contract_id"] == contract
            and r["action"]["id"] == ref
            and (
                exports_id(r["action"], pointer)
                or (
                    r["action"]["actor"] == actor
                    and r["action"]["kind"] == "http_request"
                )
            )
            and r["ok"]
        ]
        if len(rows) != 1:
            raise ValueError("未取得当前用例的唯一上游操作")
        observed = rows[0]["observed_value"]
        if not 200 <= observed["status"] < 300:
            raise ValueError("上游请求未成功")
        value = json_pointer(observed["body"], pointer)
        if type(value) not in (str, int) or not re.fullmatch(
            r"[a-zA-Z0-9_-][a-zA-Z0-9_.-]{0,159}", str(value)
        ):
            raise ValueError("上游结果不是可绑定的单段标识")
        return str(value)

    return REFERENCE.sub(resolve, text)
