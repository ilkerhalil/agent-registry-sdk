# agent-registry-sdk

**The client side of an agent registry — without the server.**

An agent process needs four things from a registry: a manifest it can trust, a scope grant it can
check, evidence it can validate, and an offline path when the registry is down. All four fit in
`pydantic` + `cryptography`. Pulling FastAPI and psycopg into every agent container for that is how
supply chains grow.

```python
from agent_registry_sdk import AgentRuntime, HmacSigner

runtime = AgentRuntime(
    base_url="https://registry.internal",
    api_key="runtime-key",
    signing_key=os.environ["REGISTRY_SIGNING_KEY"],
    grant_verifier=HmacSigner(os.environ["GRANT_KEY"]),
    tenant="denizbank",
    cache_dir="/var/lib/agent-cache",
)
agent = runtime.resolve("claim-triage")  # signature verified locally
agent.manifest_hash  # pin it in your logs
agent.grant_token  # re-verify on every tool call
```

## What is in here

- `manifest` — the contract schema and its canonical `sha256`
- `runtime` — signed `resolve`, grant verification, TTL cache, offline fallback
- `grants` — short-lived scope grants, `require_scopes`
- `signing` / `signers` — HMAC and Ed25519 (JWKS included)
- `eval_result` / `eval_attestation` — validate and sign the evidence a registry accepts
- `payload` — the exact bytes the registry signs, so both sides share one implementation

Nothing else. No FastAPI, no psycopg, no registry CLI, no database.

## Install

```bash
uv add agent-registry-sdk          # pydantic + cryptography
```

## Versioning

The SDK follows the registry's *contract*, not its releases: a field added to a response is a minor
bump, a changed signature or hash input is a major one. `agent-registry` (the server) depends on this
package and re-exports these names, so `from agent_registry.runtime import AgentRuntime` keeps
working for existing code.

## Status

12 tests, `uv run pytest`, `uv run ruff check .`, `uv run mypy src`.

## Publishing

Tag-driven, credential-free (PyPI trusted publishing):

```bash
git tag v0.1.0 && git push origin v0.1.0
```

One-time setup on PyPI → *Publishing* → *pending publisher*: owner `ilkerhalil`, repository
`agent-registry-sdk`, workflow `publish.yml`, environment `pypi`. The workflow builds with `uv build --no-sources`
so the development path source never leaks into the metadata, and prints the resulting
`Requires-Dist` lines before uploading.

Publish this package **first**: the other two depend on `agent-registry-sdk>=0.1.0,<0.2`.
