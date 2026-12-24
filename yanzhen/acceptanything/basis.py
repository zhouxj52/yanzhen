"""Find matching authored context. Never infer expected effects from the app under test."""

import re


_METHOD_ORDER = re.compile(
    r"(?ix)\b(?:"
    r"(?:order|sort|group|organize|arrange|declare)\s+(?:the\s+|all\s+)?(?:rpc|method|field|argument|param(?:eter)?|import|declaration|propert(?:y|ie)|message|class)(?:s|es)?"
    r"|(?:rpc|method|field|argument|parameter|import|declaration|property|message)s?\s+(?:ordering|order|naming\s+(?:rules?|style|convention))"
    r"|(?:method|field|rpc)s?\s+(?:(?:must|should|shall)\s+)?(?:be\s+)?(?:sorted|ordered|grouped)\s+by"
    r"|(?:code|coding|naming|style|formatting)\s+(?:style\s+)?(?:conventions?|guidelines?|rules?)"
    r"|(?:pre-commit|post-commit|post-checkout|git\s+hooks?|create\s+table)"
    r")\b|(?:方法|字段|参数|接口)(?:命名规范|排列顺序|声明顺序)"
)
_DENY = re.compile(
    r"(?i)\b(?:no longer|deprecated|deny|disabled|not|never|cannot|can't|shouldn't|debug|planned|todo|"
    r"unavailable|will be supported|former(?:ly)?|previously|unsupported|removed)\b"
    r"|(?:不(?:允许|得|支持|可|能)|暂未|弃用|未实现|计划支持)"
)


def technical(text):
    return bool(_METHOD_ORDER.search(text))


def non_business(item):
    return (
        not item.get("required")
        and item.get("origin") != "operator"
        and not item.get("path", "").lower().endswith(".feature")
        and technical(item["text"])
    )


def object_term(entity):
    """Minimal plural handling; tag is not a tagger."""
    term = re.escape(entity)
    if entity.endswith("ies") and len(entity) > 4:
        term = re.escape(entity[:-3]) + r"(?:ies|y)"
    elif (
        entity.endswith("s")
        and not entity.endswith(("ss", "us", "is"))
        and len(entity) > 3
    ):
        term = re.escape(entity[:-1]) + "s?"
    return r"(?<![\w-])" + term + r"(?![\w-])"


def resource_relevance(item, path):
    """Rank explicit endpoints ahead of authored prose naming the object of creation.
    A match can only be used as context; the write needs a separate offline contract.
    """
    text = item["text"]
    if item.get("conflict") or item.get("origin") == "withheld" or non_business(item):
        return 0
    if not path or path == "/" or _DENY.search(text):
        return 0
    cleaned = re.sub(r"[*\x60]", "", text)
    route = re.escape(path.rstrip("/")) + r"/?(?![/\w.-])"
    if re.search(r"\bPOST\s+" + route, cleaned):
        return 4
    if (
        item.get("origin") == "operation"
        and re.search(r"(?i)\b(?:endpoints?|resources?|operations?)\b|接口", cleaned)
        and re.search(r"\bPOST\b", cleaned)
        and re.search(r"\bGET\b", cleaned)
        and re.search(r"(?<![\w/])" + route, cleaned)
    ):
        return 3
    entity = path.rstrip("/").split("/")[-1].casefold()
    if len(entity) < 2 or entity in {"api", "new", "create", "add"}:
        return 0
    noun = object_term(entity)
    verb = r"\b(?:creat(?:e|es|ing)|add(?:s|ing)?|writ(?:e|es|ing)|sav(?:e|es|ing)|publish(?:es|ing)?|post(?:s|ing)?)\s+"
    article = (
        r"(?:(?:a|an|the|another|new|their|your|own|first|single|one|more)\s+){0,4}"
    )
    if re.search(verb + article + noun, cleaned, re.I) and not re.search(
        noun
        + r"\s+(?:field|attachment|attribute|file|property|schema|filter|key|format|version|comment|link|column)s?\b",
        cleaned,
        re.I,
    ):
        return 2
    if re.search(
        r"(?:新建|写入|创建|添加|保存|新增)(?:一个|新的)?\s*"
        + re.escape(entity)
        + r"(?![a-zA-Z0-9_-])",
        cleaned,
        re.I,
    ):
        return 2
    return 0
