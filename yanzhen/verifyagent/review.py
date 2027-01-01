"""Human revisions and bounded clarification rounds; never alter the parent."""
from __future__ import annotations

from pydantic import Field

from . import repository as repo
from .planning import draft
from .schema import Bundle, ClarificationTurn, Strict


class Answer(Strict):
    question_index: int = Field(ge=0, le=19)
    answer: str = Field(min_length=1, max_length=2000)


class ClarifyInput(Strict):
    parent_digest: str = Field(pattern=r'^[a-f0-9]{64}$')
    provider: str = Field(pattern=r'^(openjiuwen|deepseek|qwen|jiuwenswarm)$')
    answers: list[Answer] = Field(min_length=1, max_length=20)


def check_parent(parent: Bundle, expected: str | None):
    if parent.digest != parent.calculate_digest() or (expected is not None and expected != parent.digest):
        raise ValueError('清单版本已变化，请重新载入并审阅当前版本后再保存。')


def revision(parent: Bundle, requirements: str, supplied, expected: str | None = None) -> Bundle:
    check_parent(parent, expected)
    if parent.clarification_history and requirements != parent.requirements:
        raise ValueError('已记录补充回答，请保留完整需求；改变原始需求时请重新生成清单。')
    result = Bundle(requirements=requirements, target_id=parent.target_id, provider='manual',
                    version=parent.version + 1, parent_id=parent.id,
                    discovery=parent.discovery, original_requirements=parent.original_requirements,
                    clarification_history=parent.clarification_history, **supplied.model_dump())
    result.digest = result.calculate_digest()
    repo.save_bundle(result)
    return result


async def clarify(parent: Bundle, request: ClarifyInput) -> Bundle:
    check_parent(parent, request.parent_digest)
    if parent.frozen or not parent.clarification_questions:
        raise ValueError('当前版本没有待回答的问题；已冻结的标准不会被重新解释。')
    if len(parent.clarification_history) >= 8:
        raise ValueError('已达到 8 轮澄清上限，请整理需求后重新开始。')
    indexed = {item.question_index: item.answer.strip() for item in request.answers}
    if len(indexed) != len(request.answers) or set(indexed) != set(range(len(parent.clarification_questions))) or not all(indexed.values()):
        raise ValueError('请逐条回答本轮所有问题，不要遗漏或重复提交。')
    turn = ClarificationTurn(parent_id=parent.id, questions=parent.clarification_questions,
                             answers=[indexed[i] for i in range(len(indexed))], provider=request.provider)
    requirements = parent.requirements + '\n\n' + '\n'.join(turn.answers)
    if len(requirements) > 16000:
        raise ValueError('原始需求与补充回答合计不得超过 16000 字，请精简本轮回答。')
    # Only user answers extend the authoritative requirement. Model questions,
    # previous candidate checks and target content remain contextual data.
    context = {'confirmed_qa':[t.model_dump(mode='json') for t in [*parent.clarification_history, turn]],
               'previous_candidate':{'contracts':[c.model_dump(mode='json') for c in parent.contracts],
                                     'clarification_questions':parent.clarification_questions},
               'scope':'Use the confirmed answers to revise the candidate. Preserve unresolved ambiguity as questions. '
                       'Only quote the supplied requirements, never previous checks or question text as a new authority.'}
    candidate = await draft(requirements, repo.load_target(parent.target_id), request.provider, clarification_context=context)
    data = candidate.model_dump()
    data.update(version=parent.version + 1, parent_id=parent.id,
                original_requirements=parent.original_requirements or parent.requirements,
                clarification_history=[*parent.clarification_history, turn])
    result = Bundle.model_validate(data)
    result.digest = result.calculate_digest()
    repo.save_bundle(result)
    return result
