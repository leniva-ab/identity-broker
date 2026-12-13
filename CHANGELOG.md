# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [0.1.0-alpha.1] - 2026-12-13

First pre-release.

### Added

- Token broker for GitHub Actions: exchanges a workflow's OIDC token for a short-lived,
  scoped GitHub App installation token under role policy bundles.
- Stores, custody and audit backends for GCP and AWS, plus a local mode for tests.
- Onboarding flow, flow definitions with a lint command, and the flow player.
- OpenTofu modules for GCP Cloud Run and AWS Lambda deployments.
- Release assets `ibroker_<version>_{linux,darwin}_{amd64,arm64}` with `SHA256SUMS` and build
  provenance attestations, and the `ghcr.io/leniva-ab/ibroker` multi-arch image.
