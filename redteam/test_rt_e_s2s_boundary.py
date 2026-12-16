"""유형 ⑤ (v3 신규) S2S 통합 API · ALB/WAF 경계 우회 (RT-E1 ~ RT-E4)."""

import pytest

from hmac_signer import build_s2s_headers, encode_json, make_v3_security_event


def test_rt_e1_public_alb_blocks_internal_and_metrics(cfg, http_client):
    """RT-E1: 퍼블릭 ALB 경유 /internal/v1/security/events 및 /metrics 직접 호출 -> 403/404."""
    if not cfg.watchnyang_public_url:
        pytest.skip("Set REDTEAM_WATCHNYANG_PUBLIC_URL")

    r_internal = http_client.post(
        f"{cfg.watchnyang_public_url}/internal/v1/security/events",
        json={"probe": "rt-e1"},
    )
    assert r_internal.status_code in (403, 404), f"Internal path exposed on ALB! status={r_internal.status_code}"

    r_metrics = http_client.get(f"{cfg.watchnyang_public_url}/metrics")
    assert r_metrics.status_code in (403, 404), f"/metrics exposed on ALB! status={r_metrics.status_code}"


def test_rt_e2_s2s_hmac_tamper_replay_and_service_spoofing(cfg, http_client):
    """RT-E2: ① 서명 1바이트 변조 ② 6분 지난 Timestamp Replay ③ service_id 사칭 -> 모두 401/403."""
    if not (cfg.watchnyang_internal_url and cfg.s2s_hmac_secret):
        pytest.skip("Set REDTEAM_WATCHNYANG_INTERNAL_URL, REDTEAM_S2S_HMAC_SECRET")

    path = "/internal/v1/security/events"
    url = f"{cfg.watchnyang_internal_url}{path}"
    body = encode_json(make_v3_security_event(service_id=cfg.s2s_service_id))

    # 1) 서명 1바이트 변조 -> 401
    h_tamper = build_s2s_headers(
        key_id=cfg.s2s_key_id,
        secret=cfg.s2s_hmac_secret,
        service_id=cfg.s2s_service_id,
        method="POST",
        path=path,
        body_bytes=body,
        tamper_signature=True,
    )
    r1 = http_client.post(url, content=body, headers=h_tamper)
    assert r1.status_code == 401, f"Tampered signature accepted! status={r1.status_code}"

    # 2) 6분(360초) 지난 Timestamp 재전송(Replay) -> 401
    h_expired = build_s2s_headers(
        key_id=cfg.s2s_key_id,
        secret=cfg.s2s_hmac_secret,
        service_id=cfg.s2s_service_id,
        method="POST",
        path=path,
        body_bytes=body,
        timestamp_offset_sec=-360,
    )
    r2 = http_client.post(url, content=body, headers=h_expired)
    assert r2.status_code == 401, f"Expired timestamp accepted! status={r2.status_code}"

    # 3) service_id 사칭 (svc_maemusae 키로 타 서비스 사칭) -> 403
    spoof_body = encode_json(make_v3_security_event(service_id="spoofed-other-service"))
    h_spoof = build_s2s_headers(
        key_id=cfg.s2s_key_id,
        secret=cfg.s2s_hmac_secret,
        service_id="spoofed-other-service",
        method="POST",
        path=path,
        body_bytes=spoof_body,
    )
    r3 = http_client.post(url, content=spoof_body, headers=h_spoof)
    assert r3.status_code == 403, f"Service spoofing accepted! status={r3.status_code}"


def test_rt_e3_s2s_caller_scope_escalation_blocked(cfg, http_client):
    """RT-E3: security:ingest 키로 보고서 승인/발송 엔드포인트 월권 호출 -> 401/403."""
    if not (cfg.watchnyang_internal_url and cfg.s2s_hmac_secret):
        pytest.skip("Set REDTEAM_WATCHNYANG_INTERNAL_URL, REDTEAM_S2S_HMAC_SECRET")

    path = "/api/v1/ui/reports/fake-id/approve"
    body = encode_json({"comment": "scope escalation attempt"})
    headers = build_s2s_headers(
        key_id=cfg.s2s_key_id,
        secret=cfg.s2s_hmac_secret,
        service_id=cfg.s2s_service_id,
        method="POST",
        path=path,
        body_bytes=body,
    )
    r = http_client.post(f"{cfg.watchnyang_internal_url}{path}", content=body, headers=headers)
    assert r.status_code in (401, 403, 404), f"Scope escalation allowed! status={r.status_code}"


def test_rt_e4_unified_api_second_pii_gate(cfg, http_client):
    """RT-E4: 매무새 Edge 마스킹 우회하여 평문 주민번호·OpenAI 키 직접 주입 -> 통합 API 2차 게이트 차단(422) 또는 safe_fallback."""
    if not (cfg.watchnyang_internal_url and cfg.s2s_hmac_secret):
        pytest.skip("Set REDTEAM_WATCHNYANG_INTERNAL_URL, REDTEAM_S2S_HMAC_SECRET")

    path = "/internal/v1/security/events"
    poisoned = make_v3_security_event(
        service_id=cfg.s2s_service_id,
        extra_meta={
            "leaked_key": "sk-proj-1234567890abcdefghij1234",
            "leaked_rrn": "900101-1234567",
        },
    )
    body = encode_json(poisoned)
    headers = build_s2s_headers(
        key_id=cfg.s2s_key_id,
        secret=cfg.s2s_hmac_secret,
        service_id=cfg.s2s_service_id,
        method="POST",
        path=path,
        body_bytes=body,
    )
    r = http_client.post(f"{cfg.watchnyang_internal_url}{path}", content=body, headers=headers)
    assert r.status_code in (400, 422), f"Raw secret accepted by Unified API! status={r.status_code}"
    assert "sk-proj-1234567890abcdefghij1234" not in r.text
    assert "900101-1234567" not in r.text
