from typing import Literal

from pydantic import BaseModel, ConfigDict

InputType = Literal["request", "response"]
Action = Literal["NONE", "GUARDRAIL_INTERVENED", "BLOCKED"]


class RequestData(BaseModel):
    model_config = ConfigDict(extra="ignore")

    user_api_key_hash: str | None = None
    user_api_key_alias: str | None = None
    user_api_key_team_id: str | None = None


class GuardrailRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")

    texts: list[str] = []
    input_type: InputType
    request_data: RequestData = RequestData()
    litellm_call_id: str | None = None
    litellm_trace_id: str | None = None


class GuardrailResponse(BaseModel):
    action: Action
    texts: list[str] | None = None
    blocked_reason: str | None = None
