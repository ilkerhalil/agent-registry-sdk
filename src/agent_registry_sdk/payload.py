"""resolve yanıtının imzalanan gövdesi.

Registry imzalar, istemci aynı baytları üretip doğrular: iki taraf tek bir
fonksiyonu paylaşmazsa sözleşme sessizce ayrışır.
"""

from __future__ import annotations

import json


def build_signed_payload(
    *,
    agent: str,
    tenant: str,
    version: str,
    env: str,
    manifest_hash: str,
    expires_at: str,
    region: str | None = None,
) -> str:
    payload = {
        "agent": agent,
        "tenant": tenant,
        "version": version,
        "env": env,
        "manifest_hash": manifest_hash,
        "expires_at": expires_at,
    }
    if region is not None:
        payload["region"] = region
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))
