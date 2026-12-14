---
type: Threat Model
title: Identity broker security
description: Credential model, trust boundaries, threats with controls and tests, and supply-chain rules.
status: draft
---

# Security

A design and test plan, not a claim that every threat is removed.

## Credential model

- **App private keys** exist outside KMS only in the memory of the owner's onboarding agent between the conversion response and the import (SPEC §7); the broker never holds one. The one exception is the installer App's key, which a person downloads and uploads to the agent (SPEC §7.1). Buffers the agent controls are overwritten; Go may still hold immutable string copies from JSON decoding. The window is kept short; this is a recorded residual risk.
- **Installation tokens** are bearer tokens, at most one hour, revoked by the action at job end. Audit stores only a SHA-256 hash.
- **OIDC tokens** are never stored or logged; only `jti` is stored.
- **Manifest client secrets** are discarded. **Webhook secrets** are discarded too, except for webhook roles (`deps-approve`, `deploy-gate`, `org-admin`), whose secrets are the one secret stored at rest: Secret Manager or Secrets Manager, readable by the broker's exchange and onboarding identities and written only by the agent identity. A leaked webhook secret lets an attacker send fake events, but the broker re-reads every fact through the API, so a fake event can only trigger a re-check.
- **Cloud credentials:** platform identities only. The broker's exchange and onboarding identities sign (onboarding also describes) and read webhook secrets; import and secret-version-add belong to the agent identity alone (SPEC §10).
- **Policy** arrives only as attested bundles pinned at deploy.

## Roots of trust

1. GitHub's OIDC issuer and its JWKS.
2. The deploy repository: deployment config (owners, policy repository IDs, bundle pins, `disabled_roles`, onboarding anchors) and the deploy job. Protected `main`, CODEOWNERS, approval-gated deploy environment, no broker App installed on it.
3. Each owner's policy repository (`identity-broker-policy`): protected `main`, CODEOWNERS, release workflow on `main` only.
4. Each trusted workflow repository listed in `owner.yaml` (`shared-workflows`, `repo-templates`): its `main` decides what write-role jobs run, so it is protected like the policy repository.
5. The cloud account or project that hosts the broker.

## Threat model scope

Repository writers of target repositories are inside the threat model: they can change workflows on unprotected branches and open PRs. Owner admins and operators of the deploy repository are trusted.

## Threats

| ID | Threat | Control | Test |
|---|---|---|---|
| TH-01 | Forged or altered OIDC token | JWKS signature, exact `iss`/`aud`, expiry, max age | A-01, A-02 |
| TH-02 | Untrusted owner | Owner ID allowlist in deploy config | A-03 |
| TH-03 | Replay | `jti` single use per role, atomic | A-04 |
| TH-04 | Writer runs a privileged role from a branch or PR | Write roles require a protected ref and a reusable workflow from a trusted workflow repository; `pull_request_target` denied unless listed | A-05, A-06, A-10, A-31 |
| TH-05 | Writer influences dependency automation | It runs inside the broker on webhooks; the broker re-reads the author bot user ID (`deps_author_user_ids`), changed files, version bumps and head SHA through the API | A-25 |
| TH-05a | Forged or replayed webhook | `X-Hub-Signature-256` check; dedupe by `X-GitHub-Delivery`; payload never trusted | A-23, A-24 |
| TH-05b | Writer pushes to a Dependabot branch to sneak in code | Head SHA must equal the event's; every commit must be GitHub-verified and authored by the bot (committer the bot or `web-flow`; blocked on SP-15 for real repositories); only modified manifest and lock files allowed, lock-file changes bound to the bumped packages, npm `0.0.x` never auto-approved; GitHub dismisses stale approvals on push (org-config) | A-25 |
| TH-05c | Unsafe deployment | Four layers (SPEC §9); gate rejects on unknown state; approves branch deployments only (tag deployments rejected in v1), requires the branch head to equal the deployed SHA and ignores only the requesting run's own check runs that are not yet completed | A-27, A-28 |
| TH-06 | Repository grants itself access | Only attested bundles count | A-16, A-19 |
| TH-07 | Forged bundle from a branch | Attestation verified for repository, signer workflow, `refs/heads/main`, GitHub-hosted runner | Deploy pipeline test |
| TH-08 | Rename takes over a name | Rules and targets use IDs; the owner is fixed by bundle; names resolved through the installation | A-09 |
| TH-09 | Scope escalation | Requested ≤ rule ≤ manifest; explicit IDs and permissions in mint | A-07, A-08, A-14 |
| TH-10 | Cross-owner use | Same-owner check; key and App per (owner, role) | A-17 |
| TH-11 | Leaked onboarding URL used for another App | The agent checks conversion owner and permissions against the claim before import | A-21 |
| TH-12 | Key leak during onboarding | Anchor, single-use state, agent identity check, import in the owner's cloud, best-effort wipe of buffers it owns (Go strings and `big.Int` copies cannot be wiped), no key bytes in logs | A-12, A-13 |
| TH-13 | Fail open | Every unavailable dependency returns 503; failed audit revokes the token | A-11, A-18 |
| TH-14 | Self-approval of broker-authored PRs | The broker never approves PRs authored by any role App; only Dependabot or Renovate authors (bot user ID via API, commits GitHub-verified); `pr-author` PRs need a human | A-30 |
| TH-15 | Stolen installation token | One repository default, minimal permissions, ≤ 1 h, revoked at job end, rulesets allow privileged changes only for the right App | A-15, SP-6 |
| TH-16 | Untrusted step in a token-holding job | Write-role jobs are reusable workflows from a trusted workflow repository; callers add no steps | Rule defaults |
| TH-17 | "Protected" ref that anyone can push | Event-driven guardrail check covers every ref a rule depends on | A-29 |
| TH-18 | `org-admin` weakens its own guardrails | Not installed on policy, org-config or deploy repositories; their protection is bootstrapped by hand; PR plans hold no token | A-29 |
| TH-19 | Unexpected bypass actor | Bypass lists in org-config; event-driven guardrail check | A-29 |
| TH-19a | Plan lacks a protection feature | Missing capability never counts as pass (SPEC §9.1) | A-05 |
| TH-20 | Broker compromise | Split identities, key per (owner, role), no export, KMS sign and import alerts, locked audit | A-22, manual review |
| TH-21 | Credential in logs or errors | Structured redaction; fault-injection tests per credential type | A-13 |
| TH-22 | Supply chain | Actions pinned to full SHA, native commands preferred, `go.sum`, lock files, images by digest, license policy | CI checks |
| TH-23 | Flooding | Platform throttling and max instances | Load check before v1 |
| TH-24 | Writer fakes a passing PR-policy check | Required check bound to the `governance` App as source; `governance` tokens only for `pr-policy.yml` at `refs/heads/main` on the same repository, whose central code decides the result | A-32, SP-13 |
| TH-25 | Repository writer forges contract results | `reporter` runs only from protected `main` through `report.yml`; only that App writes the `status` branch; results carry run URL and commit SHA | Manifest CI |
| TH-26 | Seeding overwrites a live repository | Seed rule mints only for a repository with no commits, only from `repo-templates`'s `seed.yml` called by protected `org-config` `main`; only `contents` and `workflows` write | A-33 |

## Before v1.0.0

- Emergency stop exercised: `disabled_roles` and suspending an installation.
- Rotation exercised once on each cloud.
- Residual risk register with an owner per risk.
- Threat walkthrough and an independent review before anyone outside the trust domain uses the broker.

## Audit

One structured record per decision (allow, deny, onboarding), written through the platform log API; a sink exports to a locked bucket (GCS retention lock, S3 Object Lock), 400 days by default. Only an admin group reads it. Records hold claims, role, repositories, permissions, bundle hash, token hash and the failed matcher on denials, never a credential.

## Dependency and license policy

- Allowed: MIT, BSD, Apache-2.0, MPL-2.0, attribution duties met.
- Legal review: GPL, LGPL, AGPL.
- Denied by default: BSL, SSPL, unlicensed, unknown, source-available. Terraform (BSL) is used only to check org-config compatibility; it is never shipped or required.
- Scan direct and transitive dependencies at the resolved version.
- New dependencies need active maintenance and roughly 5k+ GitHub stars, or a written reason. Test-only tools below the bar never ship.
