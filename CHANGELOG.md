# Changelog

Both releases are published from this repository by tag (`v*`) through PyPI's trusted publisher.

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
