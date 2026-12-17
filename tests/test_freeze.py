"""Dondurma görünümü: TTL, fail-closed, imleç."""

from __future__ import annotations

import time

import pytest

from docket import AgentFrozen, AgentRuntime


class _Registry:
    """Yalnız `/v1/revocations` uçunu taklit eder; sayfalama ve hata enjeksiyonu var."""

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
        return {"cursor": max([c["id"] for c in self.changes], default=0), "changes": changes}


def _runtime(registry: _Registry, **kwargs) -> AgentRuntime:
    return AgentRuntime(
        base_url="http://registry.invalid",
        api_key="k",
        signing_key="s",
        tenant="acme",
        fetch=registry.fetch,
        **kwargs,
    )


def _event(event_id: int, frozen: bool) -> dict:
    return {"id": event_id, "tenant": "acme", "name": "bot", "frozen": frozen}


def test_a_frozen_agent_raises() -> None:
    registry = _Registry()
    registry.changes = [_event(1, True)]
    runtime = _runtime(registry)

    assert runtime.is_frozen("bot") is True
    with pytest.raises(AgentFrozen) as excinfo:
        runtime.assert_not_frozen("bot")
    assert excinfo.value.code == "agent_frozen"


def test_unfreeze_is_seen_as_a_delta() -> None:
    registry = _Registry()
    registry.changes = [_event(1, True)]
    runtime = _runtime(registry)
    assert runtime.is_frozen("bot") is True

    registry.changes.append(_event(2, False))
    runtime.revocation_ttl_seconds = 0.0
    assert runtime.is_frozen("bot") is False


def test_within_the_ttl_no_second_request_is_made() -> None:
    registry = _Registry()
    registry.changes = [_event(1, False)]
    runtime = _runtime(registry, revocation_ttl_seconds=60)

    runtime.is_frozen("bot")
    runtime.is_frozen("bot")
    runtime.assert_not_frozen("bot")
    assert registry.calls == 1


def test_the_cursor_is_sent_back_so_history_is_not_refetched() -> None:
    registry = _Registry()
    registry.changes = [_event(1, True)]
    runtime = _runtime(registry, revocation_ttl_seconds=0.0)

    runtime.is_frozen("bot")
    registry.changes.append(_event(2, False))
    runtime.is_frozen("bot")
    assert runtime._revocation_cursor == 2


def test_stale_cache_with_an_unreachable_registry_fails_closed() -> None:
    registry = _Registry()
    runtime = _runtime(registry, revocation_ttl_seconds=0.0, revocation_max_stale_seconds=0.05)
    runtime.is_frozen("bot")  # ilk başarılı okuma

    registry.fail = True
    time.sleep(0.06)
    with pytest.raises(AgentFrozen):
        runtime.is_frozen("bot")


def test_a_first_call_failure_does_not_stop_a_just_resolved_run() -> None:
    """`resolve` az önce geçti: dondurulmadığı kanıtlandı, ağ hatası koşuyu kesmez."""
    registry = _Registry()
    registry.fail = True
    runtime = _runtime(registry)
    assert runtime.is_frozen("bot") is False


def test_a_tenant_wide_freeze_covers_every_agent() -> None:
    """`name = "*"` kiracı geneli dondurmadır: tek olay bütün ajanları kapsar."""
    registry = _Registry()
    registry.changes = [
        {"id": 1, "tenant": "acme", "name": "*", "frozen": True},
    ]
    runtime = _runtime(registry)

    assert runtime.is_frozen("bot") is True
    assert runtime.is_frozen("another-bot") is True
    with pytest.raises(AgentFrozen) as excinfo:
        runtime.assert_not_frozen("bot")
    assert "tenant scope" in str(excinfo.value)


def test_a_tenant_freeze_does_not_reach_another_tenant() -> None:
    registry = _Registry()
    registry.changes = [{"id": 1, "tenant": "globex", "name": "*", "frozen": True}]
    runtime = _runtime(registry)

    assert runtime.is_frozen("bot") is False


def test_an_unreachable_registry_from_the_start_stops_the_run_once_stale() -> None:
    """İlk çağrı koşuyu kesmez; ama dondurma durumu hiç öğrenilemiyorsa sonsuza dek sürmez."""
    registry = _Registry()
    registry.fail = True
    runtime = _runtime(registry, revocation_ttl_seconds=0.0, revocation_max_stale_seconds=0.05)

    assert runtime.is_frozen("bot") is False
    time.sleep(0.06)
    with pytest.raises(AgentFrozen):
        runtime.is_frozen("bot")
