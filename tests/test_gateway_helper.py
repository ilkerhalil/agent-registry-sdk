"""Geçit yardımcısı: dondurma + grant zorlaması + bağlam; ağ yokken fail-closed."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from docket import HmacSigner, issue_grant
from docket.gateway import GateCheck

KEY = "gateway-test-key"
TENANT = "denizbank"
AGENT = "claim-triage"


class _FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class _Registry:
    def __init__(self) -> None:
        self.calls = 0
        self.changes: list[dict] = []
        self.fail = False

    def fetch(self, url: str, _key: str, _timeout: float) -> dict:
        assert "/v1/revocations" in url, url
        self.calls += 1
        if self.fail:
            raise OSError("registry unreachable")
        since = int(url.split("since=")[1].split("&")[0])
        changes = [c for c in self.changes if c["id"] > since]
        return {
            "cursor": max([c["id"] for c in self.changes], default=0),
            "changes": changes,
        }


def _token(*, scopes=("claims:read",), audience=("claim_read",), tenant=TENANT, agent=AGENT) -> str:
    return issue_grant(
        signer=HmacSigner(KEY),
        agent=agent,
        tenant=tenant,
        version="2.3.1",
        env="prod",
        scopes=list(scopes),
        audience=list(audience),
        expires_at=datetime.now(UTC) + timedelta(seconds=300),
    )["token"]


def _gate(registry: _Registry, clock: _FakeClock | None = None, **kwargs) -> GateCheck:
    return GateCheck(
        base_url="http://registry.invalid",
        api_key="k",
        tenant=TENANT,
        agent=AGENT,
        grant_verifier=HmacSigner(KEY),
        fetch=registry.fetch,
        clock=clock or _FakeClock(),
        **kwargs,
    )


def test_allowed_when_not_frozen_and_the_grant_covers_the_tool() -> None:
    gate = _gate(_Registry())

    decision = gate.check("claim_read", _token(), required_scopes=["claims:read"])

    assert decision.allowed is True
    assert decision.status == 200
    assert decision.reason == "ok"


def test_a_frozen_agent_is_refused_with_423() -> None:
    registry = _Registry()
    registry.changes = [{"id": 1, "tenant": TENANT, "name": AGENT, "frozen": True}]
    gate = _gate(registry)

    decision = gate.check("claim_read", _token())

    assert decision.allowed is False
    assert decision.status == 423
    assert "frozen" in decision.reason


def test_a_tenant_wide_freeze_stops_every_agent() -> None:
    registry = _Registry()
    registry.changes = [{"id": 1, "tenant": TENANT, "name": "*", "frozen": True}]
    gate = _gate(registry)

    assert gate.check("claim_read", _token()).status == 423


def test_an_unfreeze_delta_is_seen_after_the_ttl() -> None:
    registry = _Registry()
    registry.changes = [{"id": 1, "tenant": TENANT, "name": AGENT, "frozen": True}]
    clock = _FakeClock()
    gate = _gate(registry, clock=clock, ttl_seconds=5)
    assert gate.check("claim_read", _token()).status == 423

    registry.changes.append({"id": 2, "tenant": TENANT, "name": AGENT, "frozen": False})
    clock.advance(6)

    assert gate.check("claim_read", _token()).allowed is True


def test_within_the_ttl_no_second_request_is_made() -> None:
    registry = _Registry()
    gate = _gate(registry, ttl_seconds=60)

    for _ in range(3):
        assert gate.check("claim_read", _token()).allowed is True
    assert registry.calls == 1


def test_an_unreachable_registry_stays_allowed_within_max_stale_then_fails_closed() -> None:
    registry = _Registry()
    clock = _FakeClock()
    gate = _gate(registry, clock=clock, ttl_seconds=5, max_stale_seconds=30)
    assert gate.check("claim_read", _token()).allowed is True  # iyi durum önbellekte

    registry.fail = True
    clock.advance(20)
    assert gate.check("claim_read", _token()).allowed is True  # hâlâ bayat sınırın içinde

    clock.advance(15)
    decision = gate.check("claim_read", _token())

    assert decision.allowed is False
    assert decision.status == 503
    assert "unknown" in decision.reason


def test_a_registry_that_was_never_reached_fails_closed_after_max_stale() -> None:
    registry = _Registry()
    registry.fail = True
    clock = _FakeClock()
    gate = _gate(registry, clock=clock, ttl_seconds=5, max_stale_seconds=30)

    assert gate.check("claim_read", _token()).allowed is True  # ilk çağrı, sınır dolmadı
    clock.advance(31)
    assert gate.check("claim_read", _token()).status == 503


def test_a_grant_for_another_tool_is_refused() -> None:
    gate = _gate(_Registry())

    decision = gate.check("branch_assign", _token(audience=("claim_read",)))

    assert decision.allowed is False
    assert decision.status == 403
    assert "audience" in decision.reason


def test_a_grant_missing_the_required_scope_is_refused() -> None:
    gate = _gate(_Registry())
    token = _token(scopes=["claims:read"], audience=["branch_assign"])

    decision = gate.check("branch_assign", token, required_scopes=["branches:write"])

    assert decision.allowed is False
    assert decision.status == 403
    assert "branches:write" in decision.reason


def test_a_grant_for_another_agent_is_refused() -> None:
    gate = _gate(_Registry())

    decision = gate.check("claim_read", _token(agent="other-agent"))

    assert decision.allowed is False
    assert decision.status == 403
    assert "another agent" in decision.reason


def test_a_broken_grant_token_is_refused() -> None:
    gate = _gate(_Registry())

    decision = gate.check("claim_read", "not-a-token")

    assert decision.allowed is False
    assert decision.status == 403


def test_the_policy_context_is_handed_to_the_engine() -> None:
    seen: dict = {}

    def decide(context: dict) -> bool:
        seen.update(context)
        return True

    gate = _gate(_Registry())
    decision = gate.check(
        "claim_read",
        _token(),
        required_scopes=["claims:read"],
        context={
            "tainted": True,
            "batch_records": 1500,
            "pilot_group": "pilot-a",
            "approval_ids": ["appr-1"],
            "subject": "cust-4711",
        },
        decide=decide,
    )

    assert decision.allowed is True
    assert seen["tenant"] == TENANT
    assert seen["agent"] == AGENT
    assert seen["tool"] == "claim_read"
    assert seen["scopes"] == ["claims:read"]
    assert seen["tainted"] is True
    assert seen["batch_records"] == 1500
    assert seen["pilot_group"] == "pilot-a"
    assert seen["approval_ids"] == ["appr-1"]
    assert seen["subject"] == "cust-4711"


def test_the_policy_engine_can_deny_the_call() -> None:
    gate = _gate(_Registry())

    decision = gate.check(
        "claim_read",
        _token(),
        context={"tainted": True, "approval_ids": []},
        decide=lambda context: (
            not context.get("tainted") and context.get("batch_records", 0) <= 1000
        ),
    )

    assert decision.allowed is False
    assert decision.status == 403
    assert decision.reason == "policy denied"
