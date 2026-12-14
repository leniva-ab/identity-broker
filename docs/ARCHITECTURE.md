---
type: Architecture
title: Identity broker architecture
description: Components, repositories, cloud mapping and the decisions behind them.
status: draft
---

# Architecture

See [SPEC.md](SPEC.md) for requirements and [SECURITY.md](SECURITY.md) for threats. Step-by-step sequences are in the animated flow player generated from `docs/flows/*.json`; they are not duplicated here.

## Decisions

| Decision | Chosen | Rejected and why |
|---|---|---|
| Build | Own Go broker; octo-sts as reference | Fork: single App, GCP only, per-repo policy |
| What the broker returns | Short-lived tokens to CI | Broker-executed operations: new broker code per job |
| Caller authentication | Broker verifies the GitHub OIDC token itself | Cloud IAM plus a second token: unproven binding |
| Policy delivery | One attested bundle per owner, pinned at deploy | Live read via a Control App: extra App, unsigned runtime input |
| Topology | One deployment per trust domain, one cloud, owners in deploy config | Both clouds live: dual import, shared state |
| Isolation | One binary, three modes, separate cloud identities: exchange and onboarding sign (onboarding also describes), only the agent in the owner's cloud imports (SPEC §10) | One identity: an onboarding bug could sign or import |
| Keys | One KMS key per (owner, role) | Per role: breaks with a second owner |
| Dependency automation | Broker acts on `pull_request` webhooks: approve as `deps-approve`, enable auto-merge as `deps-merge` | Scheduled workflow: delay and wasted Actions minutes. Event workflow in each repository: needs Dependabot OIDC and costs minutes |
| Deployment gate | Broker as custom deployment protection rule, plus environment reviewers, cloud OIDC trust and attested artifacts | Any single layer alone |
| Drift detection | Broker checks ruleset and installation webhooks against the bundle | Scheduled drift workflow |
| Key rotation | Rotate the App through the manifest flow | Same-App key from the web UI: a person holds the key |
| Audit | Structured log record, platform sink to a locked bucket; mint revoked if the write fails | Own bucket writes: extra adapter and latency |
| Org settings | `org-config` for Terraform and OpenTofu, including repository creation | Manual: drifts |
| Repositories | Separate repositories along trust boundaries plus `platform-manifest` for the map | Monorepo: policy and deploy config would share writers with product code |
| Infra code | Modules in `identity-broker`, live config in private `identity-broker-deploy`, pinned by tag | Live config in the product repository: anyone who merges code can deploy |
| Trusted workflows | `owner.yaml` lists trusted workflow repositories by ID (policy, `shared-workflows`, `repo-templates`) | Policy repository only: central workflows in `shared-workflows` could not hold write roles |
| Self-approval | Never approve PRs authored by role Apps | Allow: an App could approve its own change |
| Leases and revoke endpoint | None; the action revokes directly | Store write on the hot path with no reader |

Sources merged: `releasectl-final` (fail closed, IDs over names, deterministic tests, gates, licensing), `scm-token-broker-plugin` (manifest onboarding, KMS custody, persona Apps), the earlier AWS blueprint (signed bundle, org config as code, separate identities, data-driven diagrams, policy tests).

## Repositories per owner

The seven repositories and their visibility are listed in SPEC §12. `platform-manifest` holds the full cross-repository map; this diagram shows only the broker's runtime connections.

```mermaid
flowchart LR
  subgraph Owner[GitHub owner]
    T[Target repos]
    P[(identity-broker-policy)]
    W[(shared-workflows)]
    O[(org-config)]
    R[(repo-templates)]
    M[(platform-manifest)]
  end
  subgraph Op[Operator]
    D[(identity-broker-deploy)]
  end
  subgraph Cloud[GCP or AWS]
    X[Broker: exchange]
    N[Broker: onboarding]
    K[KMS key per owner and role]
    S[State store]
    L[Audit log sink]
  end
  T -- reusable workflows: release, PR policy, report --> W
  T -- contract-results.json via reporter --> M
  O -- create repo, then seed --> R
  P -- attested bundle --> D
  D -- deploy with pins --> X
  D -- deploy with pins --> N
  T -- OIDC --> X
  P -- OIDC: pr-author, onboarding --> X
  O -- OIDC: org-admin --> X
  GHW[GitHub webhooks: PRs, deployments, rulesets] -- signed events --> X
  X -- sign --> K
  N -- sign, describe --> K
  X --> S
  N --> S
  X --> L
  N --> L
```

## Cloud mapping

| Part | GCP | AWS |
|---|---|---|
| Host | Two Cloud Run services (exchange, onboarding), public ingress, max instances capped | Two Lambdas (arm64) behind API Gateway HTTP API with throttling |
| Keys | Cloud KMS key ring for the broker; key `<owner_id>-<role>`; exchange SA `signerVerifier` per key, plus `cloudkms.cryptoKeyVersions.list` and `.get` on its keys (a custom role, or `roles/cloudkms.viewer` per key; to confirm in SP-1); onboarding SA `signerVerifier` and describe, no import; the agent's SA `importer` (per key if SP-1 allows, else key ring plus an alert on every import) | AWS KMS key `<owner_id>-<role>`, origin `EXTERNAL`; key policy: `kms:Sign`, `kms:GetPublicKey` for exchange; `kms:Sign`, `kms:GetPublicKey`, `DescribeKey` for onboarding; `GetParametersForImport`, `ImportKeyMaterial` for the agent |
| State | Firestore Native | DynamoDB on-demand |
| Webhook secrets | Secret Manager; exchange and onboarding SAs read, only the agent SA adds versions. OpenTofu pre-creates both `<owner>-<role>-webhook` and `<owner>-<role>-next-webhook` secrets, so the agent needs only `secretVersionAdder` | Secrets Manager; same split |
| Audit | Cloud Logging sink to a bucket with retention lock | CloudWatch Logs export to S3 with Object Lock |
| Alerts | Cloud Audit Logs on KMS sign and import | CloudTrail on KMS sign and import |

No broker identity can export, disable or destroy keys. OpenTofu creates key ring, keys and buckets from deployment config and each bundle's `roles.json`.

## Extending

- New SCM: `IdentityVerifier`, `SCMProvider`, a policy `kind`; pass the contract suites.
- New cloud: `KeyCustody`, `StateStore`, `AuditLog`, a host shim, an OpenTofu module.
- Enterprise-owned Apps: a new onboarding target in `SCMProvider`.

## Repository layout (target)

```text
identity-broker/
  docs/                 # OKF bundle: index, SPEC, ARCHITECTURE, SECURITY, flows/*.json
  site/                 # flow player
  cmd/ibroker/          # one binary: ibroker serve (IBROKER_MODE=exchange|onboarding (combined on the local cloud), Cloud Run and Lambda shims), ibroker policy validate|test|explain|bundle
  internal/{core,policy,identity/github,scm/github,custody/{gcpkms,awskms,fake},store/{firestore,dynamodb,memory},audit/{gcp,aws,memory}}/
  internal/contracttest/
  test/{e2e,fakes/{oidc,github}}/
  action/
  deploy/opentofu/modules/{gcp,aws}/
  templates/{identity-broker-policy,org-config,identity-broker-deploy}/
  compose.yaml  go.mod  mise.toml
```
