from app.contract import InputType
from app.pipeline import Stage

REQUEST_STAGES: tuple[Stage, ...] = ()
RESPONSE_STAGES: tuple[Stage, ...] = ()

STAGES: dict[InputType, tuple[Stage, ...]] = {
    "request": REQUEST_STAGES,
    "response": RESPONSE_STAGES,
}


def load() -> dict[InputType, tuple[Stage, ...]]:
    return dict(STAGES)
