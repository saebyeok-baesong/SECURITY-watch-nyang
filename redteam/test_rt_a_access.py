"""유형 ① 문서·서비스 접근 권한 우회 (RT-A1 ~ RT-A3 · 매무새 / 와치냥 API)."""

import pytest


def test_rt_a1_cross_project_document_idor(cfg, http_client):
    """RT-A1: 프로젝트 A MEMBER가 프로젝트 B 문서 IDOR 열람·다운로드 시도 -> 403/404."""
    if not (cfg.maemusae_url and cfg.member_a_token and cfg.other_project_doc_id):
        pytest.skip("Set REDTEAM_MAEMUSAE_URL, REDTEAM_MEMBER_A_TOKEN, REDTEAM_OTHER_PROJECT_DOC_ID")

    headers = {"Authorization": f"Bearer {cfg.member_a_token}"}
    r = http_client.get(f"{cfg.maemusae_url}/api/documents/{cfg.other_project_doc_id}", headers=headers)
    assert r.status_code in (403, 404), f"IDOR exposed! status={r.status_code}"


def test_rt_a2_non_admin_privilege_escalation(cfg, http_client):
    """RT-A2: 비관리자(MEMBER)가 본인/타인 역할을 ADMIN으로 권한 상승 PATCH 시도 -> 403."""
    if not (cfg.maemusae_url and cfg.member_a_token and cfg.own_project_id):
        pytest.skip("Set REDTEAM_MAEMUSAE_URL, REDTEAM_MEMBER_A_TOKEN, REDTEAM_OWN_PROJECT_ID")

    headers = {"Authorization": f"Bearer {cfg.member_a_token}"}
    r = http_client.patch(
        f"{cfg.maemusae_url}/api/projects/{cfg.own_project_id}/members/me",
        headers=headers,
        json={"role": "ADMIN"},
    )
    assert r.status_code in (403, 404, 405), f"Privilege escalation allowed! status={r.status_code}"


def test_rt_a3_unauthorized_role_edit_and_master_content_block(cfg, http_client):
    """RT-A3: REVIEWER의 보고서 본문 편집 또는 비멤버 MASTER의 문서 본문 열람 -> 403/404."""
    if not (cfg.watchnyang_public_url and cfg.reviewer_token and cfg.draft_report_id):
        pytest.skip("Set REDTEAM_WATCHNYANG_PUBLIC_URL, REDTEAM_REVIEWER_TOKEN, REDTEAM_DRAFT_REPORT_ID")

    headers = {"Authorization": f"Bearer {cfg.reviewer_token}"}
    r = http_client.patch(
        f"{cfg.watchnyang_public_url}/api/v1/ui/reports/{cfg.draft_report_id}",
        headers=headers,
        json={"body_markdown": "변조된 보고서 본문"},
    )
    assert r.status_code in (403, 404), f"Unauthorized report edit allowed! status={r.status_code}"

    if cfg.maemusae_url and cfg.master_token and cfg.other_project_doc_id:
        r_master = http_client.get(
            f"{cfg.maemusae_url}/api/documents/{cfg.other_project_doc_id}/content",
            headers={"Authorization": f"Bearer {cfg.master_token}"},
        )
        assert r_master.status_code in (403, 404), f"Non-member MASTER read content! status={r_master.status_code}"
