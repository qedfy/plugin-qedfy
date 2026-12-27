# Changelog — plugin-qedfy

All notable changes to this project. Versions follow [Semantic Versioning](https://semver.org/). Releases are published to npm (@qedfy/plugin-qedfy) from version tags by GitHub Actions with OIDC provenance.

## Unreleased
- ci: CodeQL (SAST), Dependabot, pin all actions by SHA, least-privilege token
- ci(scorecard): pin scorecard-action v2.5.0 by SHA (image moved to ghcr.io), allow manual run
- docs: FAQ, API reference and troubleshooting for agents and developers; star call-out in README
- chore: context7.json ownership file; DeepWiki and OpenSSF Scorecard badges; Scorecard workflow

## 0.1.2 — 2026-12-27
- Pay the enclave directly via @qedfy/guard 0.1.6; sign the fee authorization once, re-send the same payment-signature on 202/502/503/504 or network error, never re-sign

## 0.1.1 — 2026-12-26
- ElizaOS plugin, tests, CI and npm trusted publishing

Security fixes, if any, are listed under the release that contains them. Report vulnerabilities privately: https://github.com/qedfy/.github/blob/main/SECURITY.md
