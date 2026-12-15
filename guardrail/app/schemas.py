from typing import Literal
from pydantic import BaseModel, ConfigDict, Field


class PreCallRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    request_id: str | None = None
    service_id: str = Field(default="maemusae")
    text: str = Field(..., min_length=1)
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


class PostCallRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    request_id: str | None = None
    service_id: str = Field(default="watchnyang")
    text: str
    canary_token: str | None = None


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