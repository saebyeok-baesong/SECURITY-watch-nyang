from typing import Annotated, Literal
from pydantic import BaseModel, ConfigDict, Field

from app.config import MAX_TEXTS_COUNT, MAX_TEXT_LENGTH

BoundedText = Annotated[str, Field(max_length=MAX_TEXT_LENGTH)]


class PreCallRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    request_id: str | None = None
    service_id: str = Field(default="watchnyang")
    text: str = Field(..., min_length=1, max_length=MAX_TEXT_LENGTH)
    input_tokens: int | None = Field(default=None, ge=0)
    is_evidence_data: bool = False


class PreCallResponse(BaseModel):
    decision: Literal["allow", "audit", "block"]
    policy_action: Literal["Pass", "Audit", "Block"]
    http_status: int
    rule_id: str | None = None
    event_name: str
    violation_type: Literal["None", "Injection", "PII"] = "None"
    sanitized_text: str | None = None
    matched_patterns: list[str] = Field(default_factory=list)
    masked_entities: dict[str, int] = Field(default_factory=dict)
    privacy_status: Literal["sanitized", "safe_fallback"] = "sanitized"
    latency_ms: float = 0.0


class IncidentReportDraftSchema(BaseModel):
    model_config = ConfigDict(extra="allow")

    title: str = Field(..., min_length=1, max_length=300)
    severity: Literal["P1", "P2", "P3", "P4"]
    summary: str = Field(..., min_length=1)
    recommendations: list[str] = Field(default_factory=list)


class PostCallRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    request_id: str | None = None
    service_id: str = Field(default="watchnyang")
    text: str = Field(..., max_length=MAX_TEXT_LENGTH)
    canary_token: str | None = None
    validate_report_schema: bool = False
    expected_severity: Literal["P1", "P2", "P3", "P4"] | None = None
    check_ner: bool = True


class PostCallResponse(BaseModel):
    decision: Literal["allow", "block"]
    policy_action: Literal["Pass", "Block"]
    http_status: int
    rule_id: str | None = None
    event_name: str
    violation_type: Literal["None", "Injection", "PII"] = "None"
    safe_text: str | None = None
    matched_patterns: list[str] = Field(default_factory=list)
    detected_entities: dict[str, int] = Field(default_factory=dict)
    privacy_status: Literal["sanitized", "safe_fallback"] = "sanitized"
    latency_ms: float = 0.0


# LiteLLM Generic Guardrail API contract (POST /beta/litellm_basic_guardrail_api)
LiteLLMInputType = Literal["request", "response"]
LiteLLMAction = Literal["NONE", "GUARDRAIL_INTERVENED", "BLOCKED"]


class LiteLLMRequestData(BaseModel):
    model_config = ConfigDict(extra="ignore")

    user_api_key_hash: str | None = None
    user_api_key_alias: str | None = None
    user_api_key_team_id: str | None = None


class LiteLLMGuardrailRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")

    texts: list[BoundedText] = Field(default_factory=list, max_length=MAX_TEXTS_COUNT)
    input_type: LiteLLMInputType
    request_data: LiteLLMRequestData = Field(default_factory=LiteLLMRequestData)
    litellm_call_id: str | None = None
    litellm_trace_id: str | None = None


class LiteLLMGuardrailResponse(BaseModel):
    action: LiteLLMAction
    texts: list[str] | None = None
    blocked_reason: str | None = None



# LiteLLM Generic Guardrail API contract (POST /beta/litellm_basic_guardrail_api)
LiteLLMInputType = Literal["request", "response"]
LiteLLMAction = Literal["NONE", "GUARDRAIL_INTERVENED", "BLOCKED"]


class LiteLLMRequestData(BaseModel):
    model_config = ConfigDict(extra="ignore")

    user_api_key_hash: str | None = None
    user_api_key_alias: str | None = None
    user_api_key_team_id: str | None = None


class LiteLLMGuardrailRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")

    texts: list[BoundedText] = Field(default_factory=list, max_length=MAX_TEXTS_COUNT)
    input_type: LiteLLMInputType
    request_data: LiteLLMRequestData = Field(default_factory=LiteLLMRequestData)
    litellm_call_id: str | None = None
    litellm_trace_id: str | None = None


class LiteLLMGuardrailResponse(BaseModel):
    action: LiteLLMAction
    texts: list[str] | None = None
    blocked_reason: str | None = None