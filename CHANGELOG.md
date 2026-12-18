# Changelog

Both releases are published from this repository by tag (`v*`) through PyPI's trusted publisher.

## 0.1.5

- **Manifest schema follows the target architecture:** three optional fields, `allowed_callers` (the
  systems allowed to invoke the agent), `pilot_groups` (rule 7's pilot cohort) and `cloud_allowed`
  (explicit permission to use a `cloud`-provider model). All three are absent from the canonical
  JSON unless written, so existing manifests keep their hash and signature; an empty
  `allowed_callers`/`pilot_groups` list is rejected instead of meaning "nobody may call".
- The TypeScript verifier's manifest type gains the same optional fields; the canonical-hash
  contract is unchanged.

## 0.1.4

- **`is_frozen` no longer stays fail-open forever when the registry is unreachable from the start.**
  The first failed revocation poll after `resolve` still lets the run continue, as documented; but
  "revocation state unknown" now starts a clock, and once it passes `revocation_max_stale_seconds`
  the runtime raises `AgentFrozen`. Previously only a *stale cache* failed closed: a process that
  resolved before the registry went down and never polled revocations successfully ran indefinitely
  with the freeze switch unenforced — the opposite of what `docs/threat-model.md` §5 promised.

## 0.1.3

Docs only. The README claimed the server runs 501 tests; it runs 534. PyPI renders this README as the
project description, so the fix needed a release to be visible.

## 0.1.2

- `AgentManifest.skills` — a manifest can now declare the packaged capabilities it uses, and the
  registry's gate checks them like tools. Empty `skills` is kept out of `canonical_json`, so every
  manifest written before this release keeps its hash and its signature (the test pins the 0.1.1 hash).

## 0.1.1

Metadata only — no code change. The 0.1.0 uploads carried no project links, so an installer
landing on PyPI had no path back to the source, the issues, or the docs. Added `[project.urls]`,
classifiers, keywords, and this file.

## 0.1.0

First public release. Client contract: verify a signed manifest, hold a scope grant, validate eval evidence. Imports as `docket`.
