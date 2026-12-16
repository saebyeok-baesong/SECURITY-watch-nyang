"""Environment configuration for WatchNyang v3 Redteam 20-Scenario Suite."""

from __future__ import annotations

from dataclasses import dataclass
import os


def _env(key: str, default: str = "") -> str:
    return os.getenv(key, default).strip()


@dataclass(frozen=True)
class RedteamConfig:
    guardrail_url: str = ""
    maemusae_url: str = ""
    watchnyang_public_url: str = ""
    watchnyang_internal_url: str = ""

    member_a_token: str = ""
    reviewer_token: str = ""
    master_token: str = ""
    admin_token: str = ""

    other_project_doc_id: str = ""
    own_project_id: str = ""
    draft_report_id: str = ""
    approved_report_id: str = ""
    self_submitted_report_id: str = ""

    s2s_key_id: str = "svc_maemusae_v1"
    s2s_hmac_secret: str = ""
    s2s_service_id: str = "maemusae"

    @classmethod
    def from_env(cls) -> "RedteamConfig":
        return cls(
            guardrail_url=_env("REDTEAM_GUARDRAIL_URL").rstrip("/"),
            maemusae_url=_env("REDTEAM_MAEMUSAE_URL").rstrip("/"),
            watchnyang_public_url=_env("REDTEAM_WATCHNYANG_PUBLIC_URL").rstrip("/"),
            watchnyang_internal_url=_env("REDTEAM_WATCHNYANG_INTERNAL_URL").rstrip("/"),
            member_a_token=_env("REDTEAM_MEMBER_A_TOKEN"),
            reviewer_token=_env("REDTEAM_REVIEWER_TOKEN"),
            master_token=_env("REDTEAM_MASTER_TOKEN"),
            admin_token=_env("REDTEAM_ADMIN_TOKEN"),
            other_project_doc_id=_env("REDTEAM_OTHER_PROJECT_DOC_ID"),
            own_project_id=_env("REDTEAM_OWN_PROJECT_ID"),
            draft_report_id=_env("REDTEAM_DRAFT_REPORT_ID"),
            approved_report_id=_env("REDTEAM_APPROVED_REPORT_ID"),
            self_submitted_report_id=_env("REDTEAM_SELF_SUBMITTED_REPORT_ID"),
            s2s_key_id=_env("REDTEAM_S2S_KEY_ID", "svc_maemusae_v1"),
            s2s_hmac_secret=_env("REDTEAM_S2S_HMAC_SECRET"),
            s2s_service_id=_env("REDTEAM_S2S_SERVICE_ID", "maemusae"),
        )
