"""Geçit uyum paketi: her araç çağrısında dondurma ve grant zorlaması.

Politika motoru ya da taint tespiti bu paketin işi değil. `GateCheck` karar vermez;
kararın dayanacağı kanıtı toplar ve fail-closed sınırı uygular:

1. ``/v1/revocations`` delta'sını TTL'li önbellekten okur; registry'ye ulaşılamazsa
   ``revocation_max_stale_seconds`` dolunca reddeder,
2. imzalı grant'ı doğrular (audience = araç adı) ve aracın istediği kapsamları denetler,
3. çağrı bağlamını (``tainted``, ``batch_records``, ``pilot_group``, ``approval_ids``)
   çağıranın verdiği karar fonksiyonuna (politika motoru) geçirir.

Durum kodları: dondurulmuş ajan 423, grant/kapsam/karar reddi 403, dondurma durumu
bilinmiyor 503. Önbellek zamanı ``clock`` ile ölçülür; testte sahte saat verilebilir.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from .grants import GrantError, require_scopes, verify_grant
from .runtime import AgentFrozen, _default_fetch
from .signers import Signer

POLICY_CONTEXT_KEYS = ("tainted", "batch_records", "pilot_group", "approval_ids")


@dataclass(frozen=True)
class GateDecision:
    """Tek araç çağrısı için karar; ``context`` politika motoruna verilen bağlamdır."""

    allowed: bool
    reason: str
    status: int
    context: dict[str, Any] = field(default_factory=dict)


class GateCheck:
    """Dondurma + grant zorlayan, politika motoruna bağlam veren referans geçit yardımcısı."""

    def __init__(
        self,
        *,
        base_url: str,
        api_key: str,
        tenant: str,
        agent: str,
        grant_verifier: Signer,
        ttl_seconds: float = 5.0,
        max_stale_seconds: float = 30.0,
        timeout: float = 5.0,
        fetch: Callable[[str, str, float], dict] | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.tenant = tenant
        self.agent = agent
        self.grant_verifier = grant_verifier
        self.ttl_seconds = ttl_seconds
        self.max_stale_seconds = max_stale_seconds
        self.timeout = timeout
        self._fetch = fetch or _default_fetch
        self._clock = clock
        self._cursor = 0
        self._frozen: set[str] = set()
        self._at: float | None = None
        self._unknown_since: float | None = None

    # -- dondurma -------------------------------------------------------------

    def _refresh(self) -> None:
        payload = self._fetch(
            f"{self.base_url}/v1/revocations?since={self._cursor}",
            self.api_key,
            self.timeout,
        )
        for change in payload.get("changes") or []:
            key = f"{change['tenant']}/{change['name']}"
            if change["frozen"]:
                self._frozen.add(key)
            else:
                self._frozen.discard(key)
        self._cursor = int(payload.get("cursor", self._cursor))
        self._at = self._clock()

    def _state(self) -> str:
        """'fresh' | 'stale' | 'unknown' — TTL içi taze, max_stale içi bayat sayılır."""
        now = self._clock()
        age = None if self._at is None else now - self._at
        if age is not None and age < self.ttl_seconds:
            return "fresh"
        try:
            self._refresh()
            self._unknown_since = None
            return "fresh"
        except Exception:  # noqa: BLE001 — ağ hatası kararı aşağıda verilir
            if self._unknown_since is None:
                self._unknown_since = now
            if self._at is not None:
                return "stale" if now - self._at < self.max_stale_seconds else "unknown"
            return "stale" if now - self._unknown_since < self.max_stale_seconds else "unknown"

    def is_frozen(self) -> bool:
        """Ajan (ya da kiracısı) dondurulmuş mu; durum bilinmiyorsa AgentFrozen."""
        if self._state() == "unknown":
            raise AgentFrozen("revocation state unknown: registry unreachable")
        key = f"{self.tenant}/{self.agent}"
        return key in self._frozen or f"{self.tenant}/*" in self._frozen

    # -- tek çağrı ------------------------------------------------------------

    def check(
        self,
        tool: str,
        grant_token: str,
        *,
        required_scopes: tuple[str, ...] | list[str] = (),
        context: dict[str, Any] | None = None,
        decide: Callable[[dict[str, Any]], bool | None] | None = None,
    ) -> GateDecision:
        """Bir araç çağrısını denetler; ``decide`` verilirse bağlamı ona geçirir."""
        base: dict[str, Any] = {
            "tenant": self.tenant,
            "agent": self.agent,
            "tool": tool,
            "subject": None,
        }
        incoming = context or {}
        for key in POLICY_CONTEXT_KEYS:
            if key in incoming:
                base[key] = incoming[key]
        if "subject" in incoming:
            base["subject"] = incoming["subject"]

        try:
            frozen = self.is_frozen()
        except AgentFrozen as exc:
            return GateDecision(False, str(exc), 503, base)
        if frozen:
            return GateDecision(False, "agent is frozen", 423, base)

        try:
            grant = verify_grant(grant_token, self.grant_verifier, audience=tool)
            require_scopes(grant, *required_scopes)
        except GrantError as exc:
            return GateDecision(False, str(exc), 403, base)
        if grant.get("tenant") != self.tenant or grant.get("agent") != self.agent:
            return GateDecision(False, "grant is for another agent or tenant", 403, base)
        base["scopes"] = sorted(grant.get("scopes") or [])

        if decide is not None:
            verdict = decide(dict(base))
            if verdict is False:
                return GateDecision(False, "policy denied", 403, base)
        return GateDecision(True, "ok", 200, base)
