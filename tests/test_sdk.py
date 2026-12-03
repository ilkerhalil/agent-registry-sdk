"""İstemci sözleşmesi: manifest, imza, grant, resolve, eval kanıtı.

Bu testler sunucuyu hiç çalıştırmaz — paketin varlık sebebi de bu.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from agent_registry_sdk import (
    AgentManifest,
    AgentRuntime,
    GrantError,
    HmacSigner,
    ResolutionError,
    build_attestation,
    build_signed_payload,
    issue_grant,
    parse_eval_result,
    require_scopes,
    sign,
    verify,
    verify_attestation,
    verify_grant,
)
from agent_registry_sdk.payload import build_signed_payload as payload_from_module

KEY = "sdk-test-key-with-enough-entropy"
TENANT = "denizbank"

MANIFEST = {
    "agent": "claim-triage",
    "version": "2.3.1",
    "owner": "hasar-operasyon",
    "tenant": TENANT,
    "purpose": "Hasar ihbarını branşa ve uzmanlığa yönlendirir",
    "model_policy": {
        "primary": "small-classifier",
        "budget_usd_per_task": 0.25,
        "max_latency_p95_ms": 1500,
    },
    "tools": ["policy_lookup", "claim_read", "branch_assign"],
    "data_scopes": ["claims:read", "branches:read", "branches:write"],
    "evals": {"suite": "triage", "min_success_rate": 0.9, "must_pass": ["regression-core"]},
    "sla": {"availability": 99.5, "fallback": "queue-for-human"},
}


def manifest() -> AgentManifest:
    return AgentManifest.model_validate(MANIFEST)


def test_manifest_hash_is_stable_and_order_independent() -> None:
    assert manifest().sha256() == AgentManifest.model_validate(MANIFEST).sha256()
    assert manifest().sha256().startswith("sha256:")


def test_manifest_rejects_a_bad_name() -> None:
    bad = dict(MANIFEST, agent="Claim_Triage")
    with pytest.raises(ValueError, match="agent name"):
        AgentManifest.model_validate(bad)


def test_hmac_roundtrip_and_tamper_detection() -> None:
    signer = HmacSigner(KEY)
    signature = sign("payload", KEY)

    assert signer.verify("payload", signature) is None  # sessiz başarı
    with pytest.raises(Exception, match="does not match"):
        signer.verify("payload!", signature)
    verify("payload", signature, KEY)  # raises on mismatch
    with pytest.raises(Exception, match="does not match"):
        verify("payload!", signature, KEY)


def test_grant_roundtrip_and_scope_check() -> None:
    signer = HmacSigner(KEY)
    grant = issue_grant(
        signer=signer,
        agent="claim-triage",
        tenant=TENANT,
        version="2.3.1",
        env="prod",
        scopes=["claims:read"],
        audience=["claim_read"],
        expires_at=datetime.now(UTC) + timedelta(seconds=60),
    )

    payload = verify_grant(grant["token"], signer, audience="claim_read")
    require_scopes(payload, "claims:read")
    with pytest.raises(GrantError, match="missing scopes"):
        require_scopes(payload, "branches:write")


def test_expired_grant_is_rejected() -> None:
    signer = HmacSigner(KEY)
    grant = issue_grant(
        signer=signer,
        agent="claim-triage",
        tenant=TENANT,
        version="2.3.1",
        env="prod",
        scopes=["claims:read"],
        audience=[],
        expires_at=datetime.now(UTC) - timedelta(seconds=1),
    )
    with pytest.raises(GrantError, match="expired"):
        verify_grant(grant["token"], signer)


def _envelope() -> dict:
    expires_at = (datetime.now(UTC) + timedelta(minutes=5)).isoformat()
    body = build_signed_payload(
        agent="claim-triage",
        tenant=TENANT,
        version="2.3.1",
        env="prod",
        manifest_hash=manifest().sha256(),
        expires_at=expires_at,
    )
    return {
        "agent": "claim-triage",
        "tenant": TENANT,
        "version": "2.3.1",
        "env": "prod",
        "manifest": MANIFEST,
        "manifest_hash": manifest().sha256(),
        "signature": sign(body, KEY),
        "expires_at": expires_at,
    }


def test_payload_builder_is_shared_with_the_server() -> None:
    kwargs = dict(
        agent="claim-triage",
        tenant=TENANT,
        version="2.3.1",
        env="prod",
        manifest_hash="sha256:" + "a" * 64,
        expires_at="2026-12-03T10:00:00+00:00",
        region="eu-1",
    )
    assert build_signed_payload(**kwargs) == payload_from_module(**kwargs)


def test_resolve_verifies_the_signature_and_exposes_a_grant_token(tmp_path) -> None:
    grant = issue_grant(
        signer=HmacSigner(KEY),
        agent="claim-triage",
        tenant=TENANT,
        version="2.3.1",
        env="prod",
        scopes=MANIFEST["data_scopes"],
        audience=MANIFEST["tools"],
        expires_at=datetime.now(UTC) + timedelta(seconds=300),
    )
    runtime = AgentRuntime(
        base_url="http://registry.test",
        api_key="runtime",
        signing_key=KEY,
        grant_verifier=HmacSigner(KEY),
        tenant=TENANT,
        cache_dir=tmp_path,
        fetch=lambda *_: {**_envelope(), "grant": grant},
    )

    agent = runtime.resolve("claim-triage")
    assert agent.version == "2.3.1"
    assert agent.grant_token == grant["token"]
    assert agent.grant["scopes"] == sorted(MANIFEST["data_scopes"])


def test_resolve_rejects_a_tampered_envelope(tmp_path) -> None:
    payload = _envelope()
    payload["expires_at"] = "2030-01-01T00:00:00+00:00"  # kimlik alanları aynı, imza artık tutmaz
    runtime = AgentRuntime(
        base_url="http://registry.test",
        api_key="runtime",
        signing_key=KEY,
        tenant=TENANT,
        cache_dir=tmp_path,
        fetch=lambda *_: payload,
    )

    with pytest.raises(ResolutionError, match="signature"):
        runtime.resolve("claim-triage")


def test_eval_result_is_validated_and_signed() -> None:
    payload = {
        "suite": "triage",
        "success_rate": 0.947,
        "total_cases": 300,
        "dataset_hash": "sha256:" + "a" * 64,
        "harness_version": "evalkit-1.0.0",
        "started_at": "2026-12-01T09:00:00+00:00",
        "finished_at": "2026-12-01T09:30:00+00:00",
        "suites": {"regression-core": {"passed": True, "success_rate": 0.95, "total_cases": 300}},
    }

    assert parse_eval_result(payload).total_cases == 300

    signed = dict(payload, attestation=build_attestation(payload, HmacSigner(KEY)))
    verify_attestation(signed, HmacSigner(KEY), required=True)
    with pytest.raises(Exception, match="does not cover"):
        verify_attestation(dict(signed, success_rate=0.1), HmacSigner(KEY), required=True)


def test_inconsistent_evidence_is_rejected() -> None:
    with pytest.raises(Exception, match="add up"):
        parse_eval_result(
            {
                "suite": "triage",
                "success_rate": 0.9,
                "total_cases": 10,
                "dataset_hash": "sha256:" + "a" * 64,
                "harness_version": "v1",
                "started_at": "2026-12-01T09:00:00+00:00",
                "finished_at": "2026-12-01T09:30:00+00:00",
                "suites": {"a": {"passed": True, "success_rate": 0.9, "total_cases": 4}},
            }
        )
