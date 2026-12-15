from collections.abc import Callable, Sequence
from dataclasses import dataclass

from app.contract import Action


@dataclass(frozen=True)
class Pass:
    pass


@dataclass(frozen=True)
class Mask:
    texts: list[str]


@dataclass(frozen=True)
class Block:
    reason: str


Verdict = Pass | Mask | Block


@dataclass(frozen=True)
class Stage:
    name: str
    check: Callable[[list[str]], Verdict]


@dataclass(frozen=True)
class Decision:
    action: Action
    texts: list[str]
    stage: str | None = None
    reason: str | None = None


def run(stages: Sequence[Stage], texts: list[str]) -> Decision:
    decided_by = None
    masked = False
    for stage in stages:
        verdict = stage.check(texts)
        match verdict:
            case Block(reason):
                return Decision("BLOCKED", texts, stage.name, reason)
            case Mask(new_texts):
                if len(new_texts) != len(texts):
                    raise ValueError(f"{stage.name}: texts {len(texts)}개를 {len(new_texts)}개로 바꿨다")
                texts, masked, decided_by = new_texts, True, stage.name
    return Decision("GUARDRAIL_INTERVENED" if masked else "NONE", texts, decided_by)
