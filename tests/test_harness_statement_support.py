"""The classifier only rejects unsupported readings. It cannot approve a claim."""

import pytest

from yanzhen.acceptanything.harness_support import field_only, needs_behavior


@pytest.mark.parametrize(
    "statement",
    [
        "- **name**(str, 可选)：工作流名称。",
        "* **user_id** (str): User identifier.",
        "  * **messages** (list[Message]): List of messages to add.",
        "`role`: The selected account role.",
        "**payload** (dict[str, Any] | None)：传入的业务内容。",
        "- **item**(Record): Item returned by the server.",
        "- **top_k** (int): Number of results to return.",
        "**messages** (list[str]): Records to write.",
        "* **result**(Any)：工具调用结果。",
        "| `metadata` | Dict[str, str] | Attached metadata |",
        "| account_id | str | Account ID |",
        "| `account_id` | `str` | Account ID |",
        "| 字段 | 类型 | 说明 |",
        "  :param str username: User display name.",
        "  :ivar current_id: Current identifier.",
        "name (str)",
        "session_id: str",
        "字段：设备名称",
        "**返回值**(str)：当前账户名。",
        "`account_id`",
        "- **user**(User)：账号信息。\n- **group**(Group)：所属组织。",
    ],
)
def test_no_behavior_or_independent_property(statement):
    assert needs_behavior(statement)
    assert field_only(statement)


@pytest.mark.parametrize(
    "statement",
    [
        "- **session_id**(str, 可选)：会话唯一标识。默认值：`None`，未提供时自动生成UUID。",
        "* **id**(str, 可选)：工作流的唯一标识符，默认为随机的UUID。",
        '* **name**(str, 可选)：工作流名称，默认为`""`。',
        "* **user_id** (str, optional): User identifier. Default value: `'guest'`.",
        "- **name**: 姓名，必须非空。",
        "- **serial**: An item identifier, unique across all tenants.",
        "id: A UUID in canonical format.",
        "| `strict` | bool | Whether to apply conversion. Default: True. |",
        "| color | str | red, blue | Default: red |",
        "`account_id` (int): Must be a positive integer.",
        "`player`: Field value, e.g. `alice`.",
        "**header**: `'reserved'`",
        "**level**(str): `INFO` or `WARN`.",
        "**encoding**: UTF-8",
        "**language**：支持中文、英语。",
        "`sample`: `alice`",
        "`status`: `opened` | `closed`",
        "`pattern`(str)：通配符规则。",
        "`key`(str): Key joined with a colon.",
        "`quota`(int)：范围为 1 至 50。",
        "`token_expiration` (int): Minimum 10, maximum 1024.",
        "预约日期(str)：格式为 YYYY-MM-DD。",
        "`price`: 8",
        "`created` (str): ISO 8601 date.",
        "`color` (Literal['red', 'blue']): Allowed values.",
        "`processed` (bool): Whether the write operation succeeded. Default: False.",
    ],
)
def test_field_rule_can_support_a_local_check_but_not_a_read_after_write(statement):
    assert not needs_behavior(statement)
    assert field_only(statement)


@pytest.mark.parametrize(
    "statement",
    [
        "Returns the unique session identifier for the current workflow execution.",
        "Retrieves the information associated with the current context.",
        "Returns `None` when the entry has expired.",
        "Returns: A fresh copy of the supplied record.",
        "After add(), every subsequent read returns the same value.",
        "写入成功后再次查询，返回最后一次保存的内容。",
        "| `key` | str | When provided, read() returns the record for that key. |",
        "**user_id** (str): If omitted, get_id() returns the assigned identifier.",
        "**id**(str)：未传入时由服务创建，读取时返回生成的 UUID。",
        "- **name**: 若为空，则抛出 ValueError。",
        "`count`：保存后会写入缓存，下一次读取值不变。",
        "* **data** (dict): If input is None or {}, it means no update.",
        "* **gen_mem** (bool): When False, only saves messages. Default: True.",
        "`currency`：将金额转换为指定货币。",
        "**result** (str): The handler returns the value previously stored.",
        "**id** (str): Rejected when the account is missing.",
        "**BaseError**: Raised when the item does not exist.",
        "1. **pre_execute**: Before execution, restore or clear the state.",
        "**path**(str)：当目录不存在时自动创建。",
        "**path**(str): Directory created automatically if it does not exist.",
        "示例：`read('a')` 返回 3。",
        "Example: `load(5) => 10`",
        "`f(1)` → `2`",
        "`result`: `run(1)` -> 2",
        "**items**: 脚本执行后，提交的记录会被保存。",
        "`key`: Input key.\nA later read returns this key.",
        "若未找到用户，接口返回空列表。",
        "**说明**：调用时按 id 解析参数。",
        "`add(5)`",
        "| `is_empty` | This expression accepts empty strings. | `is_empty('')` |",
    ],
)
def test_explicit_behavior_and_examples_are_not_rejected_as_fields(statement):
    assert not field_only(statement)
    assert not needs_behavior(statement)


@pytest.mark.parametrize("statement", [None, [], 42, "", "   "])
def test_missing_input_is_left_for_structural_validation(statement):
    assert not field_only(statement)
    assert not needs_behavior(statement)


@pytest.mark.parametrize(
    "statement",
    [
        '`type` (str): Tool type, such as "foo", "bar".',
        '| `mode` | str | 处理模式，值为 `"safe"` |',
        '* **operator**(str): Comparison operator, supports "==", "!=".',
        "* **role**(str): owner, editor, guest",
    ],
)
def test_literals_or_value_domains_are_local_properties(statement):
    assert field_only(statement)
    assert not needs_behavior(statement)


@pytest.mark.parametrize(
    "statement",
    [
        "* **key**(str)：当传入指定值时，服务将其复用为当前条目的标识。",
        "`Store.update(k,v)`：使用 k 索引保存数据。",
        "2. 获取条目（`read`）：当找不到条目时，自动忽略。",
        "* **key**(str): The system reuses it as the next entry ID.",
    ],
)
def test_named_operations_are_not_field_declarations(statement):
    assert not field_only(statement)
