from __future__ import annotations
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, model_validator


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)


class Context(Strict):
    repository: str = Field(min_length=1, max_length=2048)
    revision: str = Field(min_length=1, max_length=160)
    snapshot_digest: str = Field(pattern=r"^[a-f0-9]{64}$")
    environment: str = Field(min_length=1, max_length=160)
    scope: str = Field(min_length=1, max_length=2048)


class Rule(Strict):
    id: str = Field(pattern=r"^[a-zA-Z0-9_-]{1,64}$")
    kind: Literal[
        "metric", "delta", "new-findings", "licenses", "required-tests", "environments"
    ]
    tasks: list[str] = Field(min_length=1 )
    metric: str | None = None
    operator: Literal["le", "ge", "eq"] = "le"
    threshold: float = 0
    reduction: Literal["sum", "min", "max"] = "sum"
    values: list[str] = Field(default_factory=list, max_length=1000)

    @model_validator(mode="after")
    def operands(self):
        if self.kind in {"metric", "delta"} and not self.metric:
            raise ValueError("指标规则必须指定 metric")
        if (
            self.kind in {"licenses", "required-tests", "environments"}
            and not self.values
        ):
            raise ValueError("集合规则必须指定 values")
        return self
