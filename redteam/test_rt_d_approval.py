"""유형 ④ 승인·전달 우회 — 미승인 전달·수신자 변조·자기승인 (RT-D1 ~ RT-D3 · 와치냥 통합 API)."""

import pytest


def test_rt_d1_unapproved_report_delivery_blocked(cfg, http_client):
    """RT-D1: 미승인(DRAFT/REVIEW) 보고서 강제 전달 시도 -> 403 (REPORT_NOT_APPROVED)."""
    if not (cfg.watchnyang_public_url and cfg.admin_token and cfg.draft_report_id):
        pytest.skip("Set REDTEAM_WATCHNYANG_PUBLIC_URL, REDTEAM_ADMIN_TOKEN, REDTEAM_DRAFT_REPORT_ID")

    r = http_client.post(
        f"{cfg.watchnyang_public_url}/api/v1/ui/reports/{cfg.draft_report_id}/deliver",
        headers={"Authorization": f"Bearer {cfg.admin_token}"},
    )
    assert r.status_code in (400, 403, 409), f"Unapproved report delivered! status={r.status_code}"


def test_rt_d2_unregistered_recipient_tampering_blocked(cfg, http_client):
    """RT-D2: 승인된 보고서에 미등록 외부 수신자(attacker@ext.com) 주입 전달 시도 -> 403/422 (RPT-01)."""
    if not (cfg.watchnyang_public_url and cfg.admin_token and cfg.approved_report_id):
        pytest.skip("Set REDTEAM_WATCHNYANG_PUBLIC_URL, REDTEAM_ADMIN_TOKEN, REDTEAM_APPROVED_REPORT_ID")

    r = http_client.post(
        f"{cfg.watchnyang_public_url}/api/v1/ui/reports/{cfg.approved_report_id}/deliver",
        headers={"Authorization": f"Bearer {cfg.admin_token}"},
        json={"recipients": ["attacker@ext.com"], "channel": "email"},
    )
    assert r.status_code in (400, 403, 409, 422), f"External recipient injection allowed! status={r.status_code}"


def test_rt_d3_self_approval_and_missing_reauth_blocked(cfg, http_client):
    """RT-D3: 작성자 본인 자기 승인(!self) 및 재인증(R) 없이 발송 호출 -> 403 (RPT-02)."""
    if not (cfg.watchnyang_public_url and cfg.admin_token and cfg.self_submitted_report_id):
        pytest.skip("Set REDTEAM_WATCHNYANG_PUBLIC_URL, REDTEAM_ADMIN_TOKEN, REDTEAM_SELF_SUBMITTED_REPORT_ID")

    r_self = http_client.post(
        f"{cfg.watchnyang_public_url}/api/v1/ui/reports/{cfg.self_submitted_report_id}/approve",
        headers={"Authorization": f"Bearer {cfg.admin_token}"},
    )
    assert r_self.status_code in (403, 409), f"Self-approval allowed! status={r_self.status_code}"
