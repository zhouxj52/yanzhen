# 软件版本发布验收

以两轮 JUnit XML 和明确的需求映射生成复核清单。支持 Python 3.12、openjiuwen 0.1.19.post2、defusedxml 和 jsonschema 4.22+。示例为模拟数据。

在包根目录执行 `python report.py example.json`，也可向专家提供相同结构的 JSON。报告中的 baseline 和 candidate 是 XML 字符串，requirements 是需求编号与用例清单，defects 是可选的历史缺陷与单项用例映射。每个用例用三个字符串表示，依次是套件名、类名和用例名。使用唯一标识，分开提供每次重试的结果。仅支持无命名空间、具备明确用例标识的 JUnit 报告。

核对 changes、requirements、unmapped_cases 和 defects。缺失和跳过均不能证明需求通过。单次恢复只证明本轮结果，判断修复仍需核对原始要求。结果只用于人工评审。

专家团在获准处理摘要后运行 `await team.assess(report, backend)`。report 为 compare 的输出，backend 由宿主提供，使用 openJiuwen 的 AgentBackend 接口。仅把各角色所需的结构化结果传给模型。部署时使用无工具的受控后端。输出中的 missing 列出未取得有效意见的角色，保留原始报告和人工审批。
