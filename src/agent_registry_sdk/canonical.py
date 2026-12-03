"""Kanonik bayt gösterimi: imza ve hash'lerin tek kaynağı.

Aynı sözlük farklı sırada yazılırsa farklı imza çıkar; bu yüzden hem registry
hem istemci `sort_keys` + ayraçsız JSON kullanır.
"""

from __future__ import annotations

import hashlib
import json


def canonical_bytes(payload: dict) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def artifact_key(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()
