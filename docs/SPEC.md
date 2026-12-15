---
type: Specification
title: Identity broker specification
description: Requirements, policy model, verification stages and milestones for the GitHub App token broker.
status: draft
---

# Specification

**Status:** draft, not yet approved. Nothing here is implemented.
**Names:** decided (§12).

## 1. Purpose

A GitHub owner (an organization, each organization of an enterprise, or a personal account) runs several GitHub Apps, one per responsibility. CI jobs need to act as those Apps for a few minutes.

The broker lets a GitHub Actions job prove who it is with its own OIDC token and receive a short-lived installation token for exactly the repositories and permissions that a reviewed, signed policy bundle allows for that job. The broker also creates the Apps, so each private key goes straight from GitHub into a cloud KMS and exists nowhere else.

No App private key, PAT or cloud key exists in any repository, CI secret, workstation file or secret store.

## 2. Goals, non-goals, anti-goals

### Goals (v1.0.0)

- GL-1. Exchange a valid GitHub Actions OIDC token for an installation token when the owner's policy bundle allows it.
- GL-2. Bind every token as tightly as GitHub allows to the calling job: owner ID, repository ID, protected ref, the reviewed workflow that runs the job, event, environment, runner type. Record commit SHA, run ID, attempt and actor.
- GL-3. Scope every token to the fewest repositories and permissions the rule allows. Defaults: the caller's own repository and the rule's permissions.
- GL-4. Create Apps through the manifest flow for organizations and personal accounts. An onboarding agent in the owner's cloud converts the manifest code and imports each private key into the owner's KMS (§7); the broker never holds a key.
- GL-5. Sign every App JWT inside KMS. The key never leaves KMS after import, and the broker can only sign with it.
- GL-6. Run the same broker on GCP or AWS, one cloud per deployment, chosen explicitly.
- GL-7. Manage the GitHub settings the broker relies on (rulesets, bypass lists, environments) as code that works with both Terraform and OpenTofu.
- GL-8. Build and verify locally against emulators and fakes before any real deployment.
- GL-9. Generate the animated flow diagrams from data files that the end-to-end tests check.
- GL-10. Keep GitHub behind an SCM port and each cloud behind cloud ports.
- GL-11. Approve and auto-merge patch and minor dependency PRs the moment GitHub reports them, from webhooks, with no scheduled or polling workflows and no Actions minutes (§7A).
- GL-12. Gate deployments to protected environments as a GitHub custom deployment protection rule (§9).
- GL-13. Create repositories declaratively from `org-config` and seed them from `repo-templates` (§8.1).
- GL-14. Report every repository's contract test results to `platform-manifest`, which fails when design and code disagree and names the failed flow step (§15.1).

### Non-goals (v1.0.0)

- Other SCMs (GitLab) or clouds (Azure). The ports allow them later.
- Enterprise-owned Apps and the enterprise installation API. v1 treats each organization of an enterprise as its own owner.
- Release planning (the former `releasectl`).
- Broker-executed GitHub operations beyond the two webhook-driven jobs in §7A and §9. Everything else is tokens to CI.
- Deploying workloads to clouds; deploy jobs use cloud-native OIDC (§9).
- Scheduled or polling workflows.
- Token leases, a broker revoke endpoint, admin listing of tokens.
- Human or laptop token requests.
- Production environments. v1 deploys only `dev` (§10.1).
- A real AWS deployment. AWS is emulator-verified in v1 (§17.4).
- Moving everything from `aydabd/github-bootstrap`. Only what this spec names moves now; the rest has its own spec.

### Anti-goals

- Any path where a repository grants itself access by editing a file it controls.
- Any App private key at rest outside KMS.
- Answering "allow" when policy, claims, provider state or audit are unknown or failing.
- A generic GitHub proxy, or a token broader than its rule.
- One owner's job using another owner's App.
- Emulator or fake results presented as proof of real cloud or GitHub behavior.

## 3. Terms

| Term | Meaning |
|---|---|
| Owner | A GitHub organization or personal account, identified by numeric ID. |
| Role | One responsibility, backed by one GitHub App per owner. v1 roles: `release`, `deps-merge`, `deps-approve`, `pr-author`, `reader`, `org-admin`, `governance`, `reporter`, `deploy-gate`, `installer` (Enterprise Cloud only, §8.2). Seeding is a rule of `org-admin`, not its own App (§8.1). |
| Webhook role | A role whose App sends events to the broker: `deps-approve` (§7A) and `deploy-gate` (§9), on which the broker acts, and `org-admin` (§8), on which it only checks guardrails. |
| Policy repository | `identity-broker-policy`, one per owner, holding that owner's rules, App manifests, tests and broker-specific role workflows. |
| Trusted workflow repository | A repository of the same owner, listed by ID in `owner.yaml`, whose reusable workflows write-role rules may name: the policy repository, `shared-workflows` and `repo-templates`. |
| Policy bundle | Archive built and attested by a policy repository's CI. A deployment pins one bundle per owner by SHA-256. |
| Deployment config | Operator-owned file: cloud, owners and their policy repository IDs, bundle pins, `disabled_roles`. Lives in `identity-broker-deploy` (§10.1). |
| Trust domain | Everything one deployment serves. |

## 4. Token exchange

### 4.1 `POST /v1/tokens`

Request: OIDC token in `Authorization: Bearer`, body:

```json
{ "role": "release" }
```

Optional fields narrow the defaults: `repositories` (names, resolved to IDs through the role App's installation repository list, never a global lookup) and `permissions`.

The broker MUST, in order, and deny on the first failure:

1. Verify the signature against GitHub's JWKS (cached; refreshed on unknown `kid`).
2. Verify `iss`, `aud` equals the deployment audience, `exp`, `nbf`, and `iat` no older than 5 minutes.
3. Verify `repository_owner_id` is a configured owner. Load that owner's bundle.
4. Reserve `jti` for this role with a conditional write. Expiry is checked at read time; store TTL is only garbage collection.
5. Find a rule in the role's policy whose matchers all match (§5.2). Protected ref is a matcher; failing it gives `NO_MATCHING_RULE` with the failed matcher in audit.
6. Check every requested repository is in the rule's targets and belongs to the caller's owner, and every requested permission is within the rule and the App's manifest.
7. Resolve the installation (cached 15 minutes per owner, role and App ID; a requested repository missing from the cached list refreshes it once, at most once per 30 s per key, before the request is denied), build the App JWT (`iat` now − 60 s, `exp` now + 9 min, `iss` App ID), sign its digest in KMS, and mint a token for those repository IDs and permissions.
8. Write the audit record. If it cannot be written, revoke the token and return `503 AUDIT_UNAVAILABLE`.
9. Return the token.

Response:

```json
{ "token": "<opaque>", "expires_at": "…", "repositories": ["service-a"],
  "permissions": { "contents": "write" }, "policy_bundle": "sha256:…", "audit_id": "…" }
```

Tokens are opaque: no dependence on length or prefix.

### 4.2 Revocation

The consumer action's post step always calls `DELETE /installation/token` with the token. The broker has no revoke endpoint.

### 4.3 Binding: what it can and cannot do

Installation tokens are bearer tokens; GitHub cannot restrict one to a single caller. The broker binds at issuance and limits damage after:

- At issuance, the rule must match owner ID, repository ID, protected ref, the reviewed workflow (`job_workflow_ref`, which must point into one of the owner's trusted workflow repositories for every write role), event, environment and runner type.
- After issuance: one repository by default, minimal permissions, at most one hour, revoked at job end, and rulesets that allow privileged changes only for the right role's App.
- Every step in a job that holds a token can use it. For write roles the job is a reusable workflow from a trusted workflow repository, so its steps are centrally reviewed. A caller cannot add steps to a job that calls a reusable workflow.

## 5. Policy

### 5.1 Delivery: signed bundle

1. Each owner's policy repository accepts changes only through reviewed PRs: CODEOWNERS on `policies/`, `apps/`, `tests/`, `.github/workflows/`, and a ruleset on `main` with no bypass except the owner admins.
2. Its CI validates the schema, runs every rule's allow and deny tests with the broker's policy engine, and builds `policy-bundle-<version>.tar.gz` deterministically. The bundle also contains a generated `roles.json` (roles, App names, permissions) that the OpenTofu and org-config modules read, so roles are defined once.
3. The release workflow, running on `main` only, attests the bundle with GitHub artifact attestations and publishes it as a release asset.
4. The deploy pipeline verifies with `gh attestation verify` using `--repo <policy repo>`, `--signer-workflow <policy repo>/.github/workflows/release.yml`, `--source-ref refs/heads/main` and `--deny-self-hosted-runners`, then writes the bundle hash into deployment config and deploys.
5. At startup the broker checks each bundle hash against its pin, validates the schema, and checks every rule is within its App manifest. Any failure stops startup.

Policy changes take effect only through a deploy. Emergency stop: add the role to `disabled_roles` in deployment config (a config-only redeploy, seconds), or suspend the App installation in GitHub (immediate).

### 5.2 Rule matchers

| Matcher | Claim | Default |
|---|---|---|
| `repository_id` | `repository_id` | the rule's targets when `same-repository` |
| `ref` | `ref` | `refs/heads/main`; glob like `refs/tags/v*` allowed |
| `protected_ref` | `ref_protected` | `true` for every role except `reader` and `governance` (§6) |
| `job_workflow_ref` | `job_workflow_ref` | required for write roles; exact value; must point into a trusted workflow repository of this owner, at `refs/heads/main` |
| `job_workflow_sha` | `job_workflow_sha` | optional pin |
| `workflow_ref` | `workflow_ref` | optional |
| `event_name` | `event_name` | `push`, `workflow_dispatch`; others such as `pull_request_target` only if listed |
| `environment` | `environment` | optional |
| `runner_environment` | `runner_environment` | `github-hosted` |

Rules may carry `expires_at`; an expired rule never matches. The owner is implied by which bundle the rule is in.

### 5.3 Layout (per owner)

```text
identity-broker-policy/
  owner.yaml               # owner_id, trusted workflow repositories (IDs), onboarding agent, custody, login for display only
  policies/<role>.yaml
  apps/<role>.yaml         # App manifest: permissions, public: false, webhooks off
  tests/<role>/*.yaml      # allow and deny cases per rule
  .github/workflows/       # broker-specific role workflows (onboard, pr-author jobs), release (bundle)
```

```yaml
apiVersion: ibroker.policy/v1
kind: Owner
owner_id: 123456789
login: leniva-ab           # display only
trusted_workflow_repositories:
  - { id: 1000001, name: identity-broker-policy }
  - { id: 1000002, name: shared-workflows }
  - { id: 1000003, name: repo-templates }    # seed.yml only
onboarding_agent:
  url: https://agent.example.test            # https; http only for 127.0.0.1 or localhost
  identity:                                  # exactly one
    gcp_service_account: agent@project.iam.gserviceaccount.com
    # aws_role_arn: arn:aws:iam::123456789012:role/ibroker-agent
custody:                                     # where this owner's keys and webhook secrets live
  gcp_key_ring: projects/P/locations/L/keyRings/R    # or aws_region and aws_account
enterprise: example-enterprise               # optional; enables the installer role (§8.2)
control_repository_ids: [2000001]            # optional; repositories owner-repositories installs never reach (§8.2); the policy repository always is one
```

The agent URL, agent identity and custody location come only from the verified bundle, never from broker deployment config (§7). A bundle without `onboarding_agent` cannot start an onboarding.

A rule's `job_workflow_ref` must name a repository in this list. The bundle build checks the name; at startup the broker resolves each name to its ID through the installation's repository list and refuses to start if an ID differs, so a rename or a new repository with an old name cannot become trusted. General workflows (release, PR policy, report, deploy) live in `shared-workflows`; broker-specific ones live in the policy repository; `seed.yml` lives in `repo-templates`.

```yaml
apiVersion: ibroker.policy/v1
kind: RolePolicy
role: release
rules:
  - name: release-from-main
    match:
      job_workflow_ref: "leniva-ab/shared-workflows/.github/workflows/release-tag.yml@refs/heads/main"
      ref: refs/heads/main
      environment: production-release
    targets: same-repository
    permissions: { contents: write }
```

### 5.4 Policy tests and diagnosis

Every rule has at least one allow and one deny case (claims plus request, expected decision and reason). The same engine, in the `ibroker` binary, powers `ibroker policy explain <claims.json>` (subcommands `validate`, `test`, `explain`, `bundle`), which prints the nearest rule and the matcher that failed. Callers get only the reason and `audit_id`; the action prints the non-secret claims it sent.

## 6. Roles (starting content of each policy repository)

| Role | Job | Ceiling | Where the job runs |
|---|---|---|---|
| `release` | Tags and Releases | `contents: write` | Target repository, protected ref, `release-tag.yml` from `shared-workflows`. Only App in the tag ruleset bypass list. |
| `deps-merge` | Enable auto-merge on Dependabot/Renovate PRs | `contents: write`, `pull_requests: write` | Inside the broker, after `deps-approve` decides (§7A). No token leaves the broker |
| `deps-approve` | Approve patch and minor dependency PRs; its App sends `pull_request` webhooks | `pull_requests: write`, `contents: read` | Inside the broker (§7A) |
| `pr-author` | PRs in other repositories | `contents: write`, `pull_requests: write`, `workflows: write` | Policy repository or `shared-workflows`, `main`, on `push` or `workflow_dispatch`; targets listed by ID. Its PRs always need a human approval |
| `reader` | Read another repository | `contents: read`, `metadata: read` | Any repository of the owner; protected ref not required |
| `org-admin` | Apply org-config, including repository creation; its App sends ruleset and installation webhooks for the guardrail check (§8) | `administration: write`, `organization_administration: read`, `contents: write`, `workflows: write` | Apply rule: org-config repository, `main`, approval-gated environment, `administration: write` only. Seed rule (§8.1): `contents: write`, `workflows: write` only, one empty repository |
| `governance` | Post the central PR-policy result as a check run | `checks: write`, `statuses: write`, `contents: read`, `pull_requests: read`; no bypass | `pr-policy.yml` from `shared-workflows` at `refs/heads/main`, event `pull_request`, same repository. Protected ref not required because PRs run on `refs/pull/*`; the central workflow's code decides the result |
| `reporter` | Push `contract-results.json`, `runs.json` and `deploys.json` to `platform-manifest` (§15.1) | `contents: write` on `platform-manifest` only | `report.yml` (`contract-results.json`, `runs.json`) and `deploy.yml` (`deploys.json`) from `shared-workflows`, protected `main` of the reporting repository. A ruleset lets only this App write the `status` branch |
| `deploy-gate` | Custom deployment protection rule; its App sends `deployment_protection_rule` webhooks | `deployments: write`, `actions: read`, `checks: read` | Inside the broker (§9). Approves branch deployments only; tag deployments are rejected in v1 |
| `installer` | Installs role Apps on their policy targets and adds new seeded repositories to the `org-admin` installation (Enterprise Cloud only, §8.2) | Enterprise permissions "Enterprise organization installations" and "Enterprise organization installation repositories" (read and write) | org-config apply on protected `main` in the approval-gated environment. App created by hand by an enterprise owner (SP-18), no manifest |

Webhook roles run inside the broker, so writers of a target repository cannot influence them, and they cost no Actions minutes. No role uses `schedule`.

**No self-approval.** The broker never approves a PR authored by any App of the same owner's roles. Only PRs whose author is the Dependabot or Renovate bot (by bot user ID, `deps_author_user_ids`) are auto-approved (§7A). Checks for other authors may come later.

The required status check for PR policy names the `governance` App as its expected source, so a check posted by any other actor does not satisfy it.

Adding a role needs no Go code: add manifest, rules and tests, release the bundle (its `roles.json` adds the KMS key through OpenTofu), deploy, onboard.

## 7. App onboarding

The anchor is deployment config, not policy: owner ID, policy repository ID, onboarding workflow ref, and either an environment with required reviewers or, where the plan has none (free personal accounts), `actor_id`, the owner admin's actor ID. The anchor must set an `actor_id` or an `environment`; config validation refuses one with neither. A configured `actor_id` is always enforced, on any ref. Without one, the run must be on a protected ref. A private policy repository's `main` cannot be protected on GitHub Free, so without this any writer of `main` could start an onboarding. A failure is `403 NO_MATCHING_RULE` with matcher `anchor` (repository, workflow, environment), `anchor_actor` (other actor) or `anchor_protection` (no `actor_id` configured and an unprotected ref).

1. An owner admin runs `onboard.yml` in the policy repository. It calls `POST /v1/apps/onboarding` with its OIDC token and the role.
2. The broker, in onboarding mode, checks the anchor, checks the (owner, role) key exists and is empty (GCP: no enabled version; AWS: `PendingImport`), saves a single-use `state` (10 minutes) and returns a one-time URL. A registered role returns `409 ALREADY_ONBOARDED` unless `rotate: true`. A role name outside §6 and a `jti` over 256 bytes are refused before the replay store is touched.
3. The admin opens the URL. The page posts the bundle's manifest to `https://github.com/organizations/<login>/settings/apps/new`, or `https://github.com/settings/apps/new` for a personal account. The manifest's `redirect_url` is the owner's agent URL from `owner.yaml` (§5.3).
4. GitHub redirects the admin's browser to the onboarding agent: `<agent>/callback?code&state`. The agent runs in the owner's cloud (§10); the broker never sees the code or the key.
5. The agent calls `POST /v1/apps/onboarding/claim` with its cloud identity token and `state` (§11.2). The broker checks that the identity is the one registered for the state's owner, consumes `state` atomically and answers with the expected permissions and events, role, `rotate` flag, target slot and, for role `installer` only, the enterprise slug (`enterprise`).
6. The agent calls `POST /app-manifests/{code}/conversions` and checks the response's `owner.id`, permissions and events against the claim answer. On mismatch it discards everything and reports `MANIFEST_MISMATCH`. This stops a leaked URL being used to import a key for someone else's App.
7. The agent wraps the PEM with the KMS import key, imports it into the (owner, role) slot, overwrites every buffer it controls, and drops the client secret. For webhook roles it adds a version to the slot's webhook secret (§7A); for other roles the manifest disables webhooks and the secret is dropped.
8. The agent calls `POST /v1/apps/onboarding/result` with `state`, App ID, client ID, slug and `outcome` (`imported`, `MANIFEST_MISMATCH`, `KEY_APP_MISMATCH` or `IMPORT_FAILED`).
9. On `imported` the broker verifies independently with one authenticated call: a JWT signed with the new key version calls `GET /app`, which must return the reported App ID, slug and client ID. For every role but `installer` it must also return the claimed owner, permissions and events; for `installer` it must show that the App is owned by the owner's enterprise (`owner.yaml` `enterprise`). No unauthenticated lookup is used. Only then does it store the registration (owner ID, role, App ID, client ID, key reference). On failure it audits `IMPORT_FAILED` or `KEY_APP_MISMATCH` and registers nothing; the admin deletes the App in the browser (SP-5) and the slot is reset (§7.2).
10. Installation: with an installer (§8.2), the broker installs the App on exactly the repositories its rules target (listed in `policies/<role>.yaml`). Without one, the agent's done page and the audit record show the install URL and that repository list, and the admin installs the App on those repositories only, never on `identity-broker-policy`, `org-config` or `identity-broker-deploy` unless the role needs it.

Same agent, one more path: the installer App is enterprise-owned and cannot be created through the manifest flow (SP-18). Its key is uploaded by the enterprise owner to the agent's import page (§7.1).

### 7.2 Failure and recovery

- The agent never disables or deletes what it imported; its IAM is import-only.
- A refused or failed onboarding leaves the registration absent. The admin deletes the App in the browser and resets the slot with the OpenTofu module (`tofu apply -replace` of that slot key), then re-runs onboarding.
- A lost result can be retried by the agent within the state's 10 minutes; a claimed state accepts one result. After that the slot is reset.
- A refused onboarding leaves an unused webhook secret version, which the next onboarding of that slot supersedes.

### 7.1 Rotation

GitHub allows up to 25 keys per App and no expiry, but new keys can only be generated in the web UI, which hands the key file to a person. Keys in KMS cannot be exported, so the realistic risks are misuse of the broker's cloud identity or a leak on GitHub's side, not key theft.

- **Default: rotate the App.** Onboarding with `rotate: true` creates a new App through the manifest flow, so no person ever holds a key; the agent imports it into the alternate slot of the (owner, role) pair (`<owner_id>-<role>` and `<owner_id>-<role>-next`, alternating on each rotation); OpenTofu pre-creates both slots and recreates the emptied one after the old App is deleted (imported AWS keys cannot take new material). Webhook secrets are kept per slot (`<key ref>-webhook`), so a rotation never overwrites the live secret. The base slot's App is named `<login>-<role>` and the alternate slot's `<login>-<role>-2`, because GitHub App names are unique across all accounts (SP-17).
- **Pending until promoted.** The verified rotation result stores the new App as a pending registration under the role key `<role>@next` with status `pending`. The live registration is untouched, so exchanges and webhooks keep using the old App. The webhook router verifies deliveries of a pending App with its per-slot secret but only audits them as `pending`; it dispatches nothing.
- **Promote.** After an admin installs the new App on the same repositories (one click; outside Enterprise Cloud no install API exists for org-owned Apps, §8.2), `POST /v1/apps/onboarding` with `{"role": "...", "promote": true}` (same anchor checks as a start; `rotate` and `promote` together are `BAD_REQUEST`) checks that the pending registration exists and that the pending App has an installation (listed with the pending App's own JWT: for the owner, or for `installer` on the owner's enterprise). If either is missing it returns `400 BAD_REQUEST` with the matcher `pending` or `installation` in the audit record. Otherwise it makes the pending values the live registration (status `registered`), deletes the `@next` entry and audits the promotion. The old App's slot stays enabled until OpenTofu recreates it, so a second rotation is refused (`409`) until then. org-config moves ruleset bypass entries to the new App ID from the App registry; then the old App is deleted and its key scheduled for destruction.
- **When:** on suspected compromise, when broker operators change, and yearly.
- **Emergency first:** suspend the App installation in GitHub (immediate), then rotate.
- **Same-App key rotation** (admin generates a key in the UI; a local tool wraps it with the KMS import key and deletes the file) is a documented last resort only, because a laptop briefly holds the key.
- **Installer key (the one exception).** An enterprise-owned App cannot be created through the manifest flow (SP-18), so the enterprise owner creates the `installer` App by hand and generates its key in the web UI. The admin runs `onboard.yml` with role `installer`; the broker returns `<agent url>/import?state=<state>` instead of the manifest page. The admin uploads the downloaded file to that import page (`GET/POST /import`, HTTPS inside the owner's cloud). The agent first claims the state with its identity (§7 step 5); the claim response carries the expected enterprise slug. The agent signs a JWT with the uploaded key in memory, and `GET /app` must return an App owned by that enterprise (owner type Enterprise, slug match) before it imports the key into `<owner_id>-installer`. It then posts the result as in §7 and the broker verifies it as in §7 step 9. The admin deletes the file and every other key of that App in the UI. Rotation of the installer repeats this.

## 7A. Dependency PRs from webhooks

The `deps-approve` App subscribes to `pull_request` events. GitHub sends them to `POST /v1/webhooks/github`.

1. Verify `X-Hub-Signature-256` with the App's webhook secret. Reject on mismatch.
2. Deduplicate by `X-GitHub-Delivery` with a conditional write; a repeat is acknowledged and ignored.
3. Treat the payload only as a hint. For `opened`, `reopened` and `synchronize`, re-read the PR through the API and require all of: the author is the Dependabot or Renovate bot (by bot user ID, `deps_author_user_ids`), the head branch is unchanged since the event, the PR changes only dependency manifests and lock files (only modified files; added, removed or renamed files are refused), every commit is GitHub-verified and authored by the bot (committer the bot or `web-flow`), lock-file changes are bound to the bumped packages (a lock entry that is not a bumped package is refused), and every bumped package moves by patch or minor only (parsed from the PR's file diff, not its title; npm `0.0.x` versions are never auto-approved). The repository must be in a `deps` rule's targets in the owner's bundle.
4. Approve the PR as `deps-approve`.
5. Enable auto-merge as `deps-merge` with `expectedHeadOid` set to the approved head, after re-reading the PR head once more following the commit and file reads; if the head moved, nothing is approved (GitHub merges once required checks and reviews pass; nothing waits or polls).
6. Write the audit record. Any failed check, unknown state or API error means no action, an audit record, and a 200 to GitHub (GitHub does not retry on 200; the next push event re-evaluates).

The webhook secret is the one secret the design stores at rest, in Secret Manager (GCP) or Secrets Manager (AWS), readable only by the exchange identity. It is low value: a forged event can only make the broker re-check a PR through the API, because the payload is never trusted. KMS HMAC keys are not used because their message size limits (4 KiB on AWS) are smaller than webhook bodies.

Repository prerequisites, managed by org-config: auto-merge allowed, required status checks on the default branch, and the `deps-approve` App counted as a valid reviewer (SP-4).

## 8. Org configuration as code

`org-config` (one private repository per owner) manages repositories (§8.1), branch and tag rulesets, their bypass lists (role Apps only, from `roles.json`), and environments with required reviewers, via the `integrations/github` provider. CI validates it with both `terraform` and `tofu`.

- PR jobs run only `fmt` and `validate`, with no token.
- `plan` and `apply` run on `main` in an environment that requires approval, with an `org-admin` token from the broker.
- Drift is detected by events, not schedules: the `org-admin` App subscribes to `repository_ruleset`, and GitHub sends every App its own `installation` and `installation_repositories` events without a subscription (a manifest that lists them is rejected; the policy loader refuses them). The broker checks each ruleset and installation change against the bundle (bypass lists contain only role Apps; every ref a rule depends on is still protected; installations only on rule targets). A violation writes an alert audit record. `plan` on `main` also shows drift whenever org-config changes. Classic branch protection is not watched: org-config uses rulesets only, and a classic rule set by hand shows up only in `plan` (SP-12).
- The rulesets protecting the policy, org-config and deploy repositories are bootstrapped by an owner admin by hand and are outside what `org-admin` manages. The `org-admin` App is not installed on those repositories.
- First apply and broker-down recovery: an owner admin applies with their own authenticated `gh` session.

Later: custom properties, OIDC subject template, enterprise-level settings.

### 8.1 Repository creation

1. A reviewed PR adds one entry to the repository list in `org-config`: name, visibility, templates to apply.
2. `apply` on `main` creates the repository with the `org-admin` token, plus its rulesets and settings. A second apply changes nothing.
3. GitHub does not add a repository to the installation of the App that created it when that installation is on selected repositories (SP-14). So before seeding, the new repository is added to the `org-admin` installation. In v1 this covers only the `org-admin` installation and only the repositories the seed job handles (those with `templates`). Other roles' installations and repositories without templates are not added automatically (§21):
   - Enterprise Cloud: the `installer` role (§8.2) calls `PATCH /enterprises/{enterprise}/apps/organizations/{org}/installations/{installation_id}/repositories/add` for the `org-admin` installation.
   - Free and Team: no App can do it. An owner admin adds the repository in the installation settings, or with their own session through `PUT /user/installations/{installation_id}/repositories/{repository_id}`, and then reruns the seed job.
4. The next job of the same apply workflow calls `leniva-ab/repo-templates/.github/workflows/seed.yml@main` (so the renderer and the templates change together). It renders the chosen templates (languages, quality profiles, editor and agent files) into the new repository in one commit.
5. Seed token: the `org-admin` App's seed rule. It matches `repository_id` of `org-config`, protected `main`, the approval-gated environment and `job_workflow_ref` of `repo-templates`'s `seed.yml` at `refs/heads/main`; its target kind is `empty-repository`. At mint the broker resolves the requested name through the `org-admin` installation's repository list and checks the repository has no commits (the commits API answers 409 for an empty repository). The token has only `contents: write` and `workflows: write` on that one repository.
6. Why no separate `seed` App: `org-admin` already holds `administration: write` on every repository it manages, so a seed rule on it adds no reach; a separate App would be one more installation that step 3 must extend for each new repository.

After migration `aydabd/github-bootstrap` is archived read-only and its leftover `bootstrap-e2e-*` repositories are deleted (separate spec).

### 8.2 Installer role (Enterprise Cloud only)

- An enterprise-owned App with the enterprise permissions "Enterprise organization installations" and "Enterprise organization installation repositories" (read and write), installed on the enterprise account. Created by hand by an enterprise owner (SP-18); its key goes through the agent's import page into the owner's slot `<owner_id>-installer` (§7.1). The owner registration carries the enterprise slug (`enterprise` in `owner.yaml`). One org per enterprise is assumed in v1.
- Uses: (a) after registration or promote, install the role App with `POST /enterprises/{enterprise}/apps/organizations/{org}/installations` and `repository_selection: selected` on the repositories its rules target, which replaces the install click of §7; (b) org-config apply adds a new repository to the `org-admin` installation before seeding, for the repositories the seed job handles (§8.1 step 3); other roles' installations are not extended in v1 (§21).
- Install targets per role: the repository IDs listed in its rules' targets, plus the `repository_id` matchers of `same-repository` rules. Rules with `owner-repositories` get every repository in the `org-config` list except the control repositories (§8). `empty-repository` rules are served at seed time (§8.1 step 3). A role whose targets resolve to no repository gets no install call and the audit record `installer: no targets`.
- It is the most powerful credential of the system: its own role in the bundle, minted only by org-config apply on protected `main` in the approval-gated environment, and used inside the broker for (a); never handed to workflows for anything else.
- Owners without an enterprise (Free, Team, personal accounts) have no install API: the install URL and repository list are shown instead (§7 step 10). Nothing else differs.

## 9. Protected deployments

Four layers. Each one alone is bypassable; together they are not.

1. **GitHub environment** (org-config): deployment branches and tags limited to protected refs; required reviewers with self-review prevented; administrators cannot bypass.
2. **Cloud trust:** deploy jobs authenticate with the cloud's own GitHub OIDC trust (GCP Workload Identity Federation, AWS `AssumeRoleWithWebIdentity`), conditioned on `repository_id`, `environment` and `job_workflow_ref` of a central reusable deploy workflow in `shared-workflows`; sessions of at most one hour. The broker is not in this path.
3. **Attested artifacts only:** artifacts carry GitHub artifact attestations from a protected ref; the cloud refuses anything else (GCP Binary Authorization; AWS Lambda code signing or a Kubernetes admission policy).
4. **Broker gate** (`deploy-gate`, custom deployment protection rule): on `deployment_protection_rule` events the broker verifies the signature, deduplicates, then checks through the API that the deployment is for a branch (tag deployments are rejected in v1) whose head equals the deployed SHA, that the branch is protected, all check runs on the commit succeeded (a check run of the requesting run's own suite that is not yet completed is ignored; a completed one that did not succeed rejects), the environment's rule in the bundle matches, and no change freeze from the bundle is active. It answers `approved` or `rejected` with a reason through the deployment protection rule API. Unknown state means `rejected`.

### 9.1 Plan capabilities

| Capability in private repositories | GitHub Free (org) | Pro (personal) | Team | Enterprise |
|---|---|---|---|---|
| Protected branches and rulesets (`ref_protected` true) | public only | yes | yes | yes |
| Environments, deployment branch rules | public only | yes | yes | yes |
| Required reviewers on environments | public only | public only | public only | yes |
| Custom deployment protection rules (layer 4) | public only | public only | public only | yes |

The broker never treats a missing capability as a pass: write roles deny when the ref is not protected, and org-config fails `plan` if an environment's protections cannot be applied. Test repositories in `leniva-ab` stay public so every layer can be tested.

## 10. Deployment, opt-in, idempotency

- One deployment per trust domain on one cloud; `cloud` must be set. One binary, `ibroker serve` with `IBROKER_MODE=exchange|onboarding|onboarding-agent`, three modes with separate cloud identities:
  - `exchange` (token exchange and webhooks): signs, and reads webhook secrets at runtime (cached briefly, never persisted).
  - `onboarding` (start, claim, result, promote): signs and describes keys (slot state checks; result verification, promote's installation listing and installer installs sign with the new or pending key) and reads webhook secrets. It cannot import or write secrets.
  - `onboarding-agent`: runs in the owner's cloud, one owner per agent, with no GitHub credentials and no bundle; its config is owner ID, broker URL, slot references and secret-store location. Its identity can import into that owner's slot keys only and add a version to the per-slot webhook secrets. Nothing else.
- The agent is on-demand. The OpenTofu module variable `onboarding_agent` (default `false`) creates it and its IAM, or removes both; it exists only during an onboarding or rotation. Hosting: Cloud Run, or Lambda with a function URL, or a container (Helm chart, `docker run`). Only the admin's browser must reach it, so an internal load balancer, VPN or `kubectl port-forward` is enough; the module also offers a public HTTPS URL for the simple case.
- The agent proves its identity to the broker with a cloud token: on GCP a Google-signed ID token with the broker URL as audience (the broker checks issuer and the registered service account email); on AWS a presigned `sts:GetCallerIdentity` request (the broker runs it and checks the registered role ARN); locally the fake issuer (SP-19).
- One KMS key per (owner, role) slot, named `<owner_id>-<role>`, created by OpenTofu from deployment config and `roles.json`. Each key's policy names only the broker's signing identity, the broker's describe identity and the agent identity.
- Deployment config lives in `identity-broker-deploy`, protected like the policy repository (§10.1). Its deploy job runs on `main` in an approval-gated environment.
- Everything is opt-in: a role works for an owner only when its key exists, its manifest and rules are in that owner's bundle, its App is registered, and it is not in `disabled_roles`.

| Operation | Repeat behavior |
|---|---|
| `tofu apply` / `terraform apply` | Second apply plans zero changes |
| Onboarding a registered role | `409 ALREADY_ONBOARDED` unless `rotate: true` |
| Promoting with nothing pending | `400 BAD_REQUEST` |
| Claim with a consumed `state` | 400, no import |
| Result posted twice for one `state` | Second refused, registration unchanged |
| Token exchange | Single use per `jti` and role; the action fetches a fresh OIDC token to retry |
| Webhook delivery | Deduplicated by `X-GitHub-Delivery`; approving an approved PR or enabling auto-merge twice is harmless |
| Revoke | `DELETE` on an expired or revoked token is ignored by the action |
| Deploy with the same pins | Same decisions |
| Repository creation | Existing repository: no change; seeding a repository with commits: refused |

### 10.1 Infrastructure code and live config

Reusable OpenTofu modules live in the public product repository; live configuration lives in the private deploy repository and pins a module tag. A merge in `identity-broker` never deploys anything.

```text
identity-broker/deploy/opentofu/modules/{gcp,aws}/   # public, versioned with the broker

identity-broker-deploy/                               # private
  bootstrap/{gcp,aws}/      # state bucket, deploy identity trust; applied once by the owner
  envs/gcp-dev/             # module source pinned by tag, deployment config, bundle pins
  envs/aws-dev/             # applied against aws-emulator only in v1
```

- Each environment has its own state, its own cloud deploy identity and its own GitHub environment.
- v1 has `dev` only. Production needs a GitHub plan with private environments and required reviewers, or a public deploy repository; when added, a separate `identity-broker-deploy-prod` may hold it if separation of duties requires.

## 11. Interfaces

### 11.1 Errors

Every broker error carries `reason` and `audit_id`, never internal detail. Platform throttling returns the platform's own response.

| HTTP | Reason |
|---|---|
| 400 | `BAD_REQUEST`, `UNKNOWN_ROLE`, `ROLE_DISABLED`, `MANIFEST_MISMATCH`, `KEY_APP_MISMATCH` |
| 401 (webhooks) | `WEBHOOK_SIGNATURE_INVALID` |
| 401 | `OIDC_INVALID`, `OIDC_EXPIRED`, `OIDC_REPLAY` |
| 403 | `OWNER_NOT_TRUSTED`, `NO_MATCHING_RULE`, `SCOPE_EXCEEDS_POLICY`, `AGENT_IDENTITY_INVALID` |
| 409 | `ALREADY_ONBOARDED` |
| 503 | `KMS_UNAVAILABLE`, `SCM_UNAVAILABLE`, `STORE_UNAVAILABLE`, `AUDIT_UNAVAILABLE` |

`IMPORT_FAILED` is never an HTTP error: it is the reason in the audit record of a result the agent reports as failed (§7 step 9).

### 11.2 Endpoints

Exchange mode: `POST /v1/tokens`, `POST /v1/webhooks/github`, `GET /healthz`. Onboarding mode: `POST /v1/apps/onboarding` (start, rotate or promote), `GET /v1/apps/onboarding/{state}`, `POST /v1/apps/onboarding/claim`, `POST /v1/apps/onboarding/result`, `GET /healthz`. Onboarding agent mode: `GET /callback`, `GET /import`, `POST /import`, `GET /healthz`. Claim and result carry the agent's cloud identity token as `Authorization: Bearer <token>` (§10) and use these bodies:

| Call | Body | Response |
|---|---|---|
| `POST /v1/apps/onboarding/claim` | `{"state": "..."}` | `{"owner_id", "owner_login", "role", "rotate", "key_ref", "secret_name", "permissions", "events", "enterprise"}` (`enterprise` is set only for role `installer`, empty otherwise) |
| `POST /v1/apps/onboarding/result` | `{"state", "app_id", "client_id", "slug", "outcome"}` | `{"status"}` |

`outcome` is `imported`, `MANIFEST_MISMATCH`, `KEY_APP_MISMATCH` or `IMPORT_FAILED`. An identity not registered for the state's owner gets `AGENT_IDENTITY_INVALID` and the state is not consumed. Combined mode (`mode: combined`, only with `cloud: local`) serves both route sets from one process and one set of adapters, for a broker on a laptop (§17.4). `/healthz` returns version and bundle hashes. Nothing else.

### 11.3 Consumer action

JavaScript action (composite actions have no post step). Inputs default from organization variables (`IBROKER_URL`, `IBROKER_AUDIENCE`). It requests the OIDC token, calls the exchange, masks the token, outputs it, prints the non-secret claims and `audit_id` on denial, and revokes with `DELETE /installation/token` in a post step that always runs.

## 12. Repositories and names

Separate repositories, split along trust boundaries (different writers, visibility and tokens), plus one manifest repository that shows how they connect.

| Repository | Visibility | Holds | Writers |
|---|---|---|---|
| `identity-broker` | public | Broker code, consumer action, flow player, OpenTofu modules, templates for the other repositories | Maintainers |
| `identity-broker-deploy` | private | Live deployment config and OpenTofu environments (§10.1) | Operators only |
| `identity-broker-policy` | private, one per owner | Rules, App manifests, policy tests, broker-specific workflows, signed bundle releases (§5) | Owner admins |
| `org-config` | private | Repositories, rulesets, environments as code (§8) | Owner admins |
| `repo-templates` | public | Templates and seed renderer (§8.1) | Maintainers |
| `shared-workflows` | public | Central reusable workflows: release, PR policy, report, deploy | Maintainers |
| `platform-manifest` | private | System map, cross-repository flows, contract results (§15.1) | Maintainers; `status` branch only by the `reporter` App |

GitHub Apps are named `<owner login>-<role>`, for example `leniva-ab-release`.

The product, repository and Go module are `identity-broker`. The binary and CLI are `ibroker` (`ibroker serve`, `ibroker policy …`); environment variables and organization variables use the `IBROKER_` prefix; the container image is `ghcr.io/leniva-ab/ibroker`.

## 13. Platforms and toolchain

| Item | Choice | Version checked 2026-11-20 |
|---|---|---|
| Language | Go, standard library first | 1.27.4 |
| Consumer action | Node (JavaScript action runtime); no Bun | 26.13.1 LTS |
| IaC | OpenTofu reference; org-config also validated with Terraform | OpenTofu 1.13.9; Terraform 1.17.2 (compatibility check only) |
| Tool pinning | `mise.toml` with lockfile in every repository | — |
| GCP CLI | gcloud, owner's personal profile with isolated `CLOUDSDK_CONFIG` | 594.0.0 |
| GCP | Cloud Run (max instances capped), Cloud KMS imported `RSA_SIGN_PKCS1_2048_SHA256`, Firestore Native, Secret Manager (webhook secrets only), Cloud Logging sink to a bucket with retention lock | — |
| AWS | Lambda `provided.al2023` arm64 behind API Gateway HTTP API with throttling, AWS KMS `RSA_2048` `SIGN_VERIFY` origin `EXTERNAL`, DynamoDB on-demand, Secrets Manager (webhook secrets only), CloudWatch Logs export to S3 with Object Lock | — |
| AWS emulator | `aws/aws-emulator`, telemetry off; Floci as fallback. No published container image or versioned download: built from the SHA-256-pinned `LTS/latest` RPM, re-pinned with `make aws-emulator-pin` | pinned 1.0.1218 (2026-12-13) |
| GCP emulators | Firestore emulator; fake signer for KMS (floci-gcp optional) | — |

Pin exact versions and checksums at implementation time.

## 14. Ports

| Port | Responsibility | v1 implementations |
|---|---|---|
| `IdentityVerifier` | Verify a workload OIDC token, normalize claims | GitHub Actions |
| `SCMProvider` | Manifest conversion, installation and repository lookup, mint, webhook verification, PR review and auto-merge, deployment protection answers | GitHub |
| `SecretStore` | Read and write webhook secrets | Secret Manager, Secrets Manager, memory |
| `KeyCustody` | Sign digest, describe in the broker; import in the agent only | Cloud KMS, AWS KMS, fake |
| `StateStore` | Nonces, `jti`, App registrations | Firestore, DynamoDB, memory |
| `AuditLog` | Write one structured audit record; error if not accepted | Cloud Logging, CloudWatch, memory |

Every implementation passes the same contract suite. Bundle loading and the clock are plain functions, not ports.

## 15. Flow diagrams

- One data file per flow, `docs/flows/<flow>.json`: nodes, steps (from, to, kind, label, description, guardrail, test IDs, per-cloud API detail).
- A static player (HTML, SVG, JavaScript, no dependencies) renders and animates every flow with play, pause, step and speed, and a GCP/AWS switch. GitHub Pages publishes it from `main`.
- CI lint: steps reference known nodes, test IDs exist, every node is used.
- Trace check: the local end-to-end run records component calls in order; CI fails if a flow file and its trace differ. End-to-end results colour each step.
- ARCHITECTURE.md links to the player instead of duplicating sequences.

### 15.1 System map and contract results

- `platform-manifest` holds the system map: repositories, components, connections, cross-repository flows and a contributor guide, in the same data-file format as §15.
- Every step and connection names its tests as `<repo>/<test-id>`, for example `identity-broker/A-05`.
- Each repository's CI on `main` writes `contract-results.json` (test ID, result, commit SHA, run URL) and pushes it to the `status` branch of `platform-manifest` with a `reporter` token.
- `platform-manifest` CI fails when a referenced test does not exist, a step has no test, or a test is red; the job summary lists each failed step with its repository and test.
- The interactive map runs locally (`make map`), because Pages for private repositories needs Enterprise.
- `shared-workflows` also writes `runs.json` (last CI run per workflow, including `cancelled` and `skipped`) and `deploys.json` (last deploy per environment) beside `contract-results.json` on the `status` branch. Writers run at the end of jobs that run anyway; nothing is scheduled. The viewer re-reads the status files every 60 s only while its tab is visible, and unchanged files answer 304. Formats are owned by the writers in `shared-workflows` and the viewer in `platform-manifest`.
- An inventory lists every workflow and `action.yml` of the mapped repositories through the contents API, without cloning. The drift check fails when an item is in no flow or node and not in `unmapped.json`, or when an `unmapped.json` entry is stale. It runs in `platform-manifest` CI once `IBROKER_URL` is set, with a `reader` token and `-require-inventory`; until then it runs only locally. See the `platform-manifest` README.
- `graphify` may be used as a local exploration aid only, with `--code-only` and `GRAPHIFY_BACKEND=none`. Its inferred edges never enter the map.
- Broker production events are not shown in v1.

## 16. Documentation format

`docs/` is an OKF v0.2 bundle: `docs/index.md` declares `okf_version: "0.2"`; concept documents carry `type`, `title`, `description`, `status`. Behavior changes update spec, flows and tests in the same PR. Agent skills, subagents and hooks for building the broker live in a plugin in `leniva-ab/agent-hub`.

## 17. Verification

### 17.1 Stages

| Stage | When | Where |
|---|---|---|
| Unit | Every PR | `go test -race`, `go vet`, `gofmt`; full branch coverage on authorization code |
| Contract | Every PR | Each adapter against its emulator (`aws-emulator`, Firestore emulator) or fake |
| Policy | Every policy PR and every deploy | All allow and deny cases with the deploying `ibroker` binary |
| Local end-to-end | Every PR | `docker compose`: broker in both modes, `aws-emulator`, Firestore emulator, fake signer, fake OIDC issuer, fake GitHub; trace check |
| IaC | PRs touching IaC | `fmt`, `validate`, `test`; org-config with both tools |
| Real end-to-end | Before every release tag | Dev GCP deployment, `leniva-ab` test repositories, cleanup after; dev AWS once a real account exists (§17.4) |
| Sandbox gate | After v1.0.0, every change | Separate sandbox owner and cloud accounts |

Emulator and fake results never prove real IAM, KMS import or GitHub behavior. The broker's own releases never use a token from the deployment being released.

### 17.2 Adversarial acceptance tests

| ID | Case | Expected |
|---|---|---|
| A-01 | Unknown signing key | 401 `OIDC_INVALID` |
| A-02 | Wrong `aud`/`iss`, expired, `iat` too old | 401 |
| A-03 | Owner not configured | 403 `OWNER_NOT_TRUSTED` |
| A-04 | Same `jti` twice for a role, including concurrently | Exactly one succeeds; the other 401 `OIDC_REPLAY` |
| A-05 | Unprotected ref or feature branch for a write role | 403 `NO_MATCHING_RULE` |
| A-06 | Job not running the rule's reusable workflow, or wrong workflow SHA when pinned | 403 |
| A-07 | Permission above rule or manifest | 403 `SCOPE_EXCEEDS_POLICY` |
| A-08 | Repository outside targets | 403 |
| A-09 | Renamed repository with a different ID | 403 |
| A-10 | `pull_request_target` against a rule that does not list it | 403 |
| A-11 | KMS, store or GitHub unavailable | 503, no token |
| A-12 | Claim with missing, reused or expired `state` | 400, no import |
| A-13 | No key, installation token or OIDC token in logs, errors, store or audit | Zero matches |
| A-14 | Minted token has exactly the resolved repository IDs and permissions | Fake GitHub asserts the request |
| A-15 | Action post step revokes; second revoke harmless | Pass |
| A-16 | Policy file inside a target repository | Ignored |
| A-17 | Owner A's job asks for owner B's repository | 403 |
| A-18 | Audit write fails after mint | Token revoked, 503 `AUDIT_UNAVAILABLE` |
| A-19 | Bundle hash differs from pin, or a rule exceeds its manifest | Broker refuses to start |
| A-20 | Role in `disabled_roles` | 400 `ROLE_DISABLED` |
| A-21 | Conversion returns an App of another owner or with other permissions | Agent discards, reports `MANIFEST_MISMATCH`, no import |
| A-22 | Any broker identity (exchange, onboarding) tries to import or add a secret version; the agent identity tries to sign | Denied by KMS and the secret store (real end-to-end) |
| A-23 | Webhook with a bad or missing signature | 401, no action |
| A-24 | Same `X-GitHub-Delivery` twice | Second ignored |
| A-25 | Payload claims Dependabot, API says another author; or a major bump; or non-manifest files changed; or head moved since the event | No approval, no auto-merge, audit record |
| A-26 | Patch or minor Dependabot PR in a target repository | Approved by `deps-approve`, auto-merge enabled by `deps-merge` |
| A-27 | Deployment gate: unprotected ref, a failed check, no matching environment rule, active change freeze, or GitHub API error | `rejected` with reason |
| A-28 | Deployment gate: all conditions met | `approved` |
| A-29 | Ruleset event adds an unexpected bypass actor, or removes protection from a ref a rule depends on | Alert audit record |
| A-30 | Dependency-shaped PR authored by one of the owner's role Apps | No approval, audit record |
| A-31 | Rule's `job_workflow_ref` points into a repository not in `trusted_workflow_repositories` | Bundle refused at build and at broker start |
| A-32 | `governance` token requested from a workflow other than `pr-policy.yml` at `refs/heads/main`, or for another repository | 403 `NO_MATCHING_RULE` (other workflow) or 403 `SCOPE_EXCEEDS_POLICY` (other repository) |
| A-33 | Seed-rule token requested for a repository that already has commits, or from a workflow other than `repo-templates`'s `seed.yml` | 403 |
| A-34 | Agent converts a code for an App of another owner | Agent refuses, nothing imported, `MANIFEST_MISMATCH` |
| A-35 | Claim or result from an identity not registered for the state's owner | 403 `AGENT_IDENTITY_INVALID`, state not consumed |
| A-36 | Claim with a reused `state` | Refused, no import |
| A-37 | Result whose key does not belong to the reported App (`GET /app` mismatch) | Refused, audited `KEY_APP_MISMATCH`, registration absent |
| A-38 | The broker's cloud identities hold no import permission | IaC test passes |
| A-39 | With an installer, a new registration | Installation on exactly the rule targets |
| A-40 | Without an installer, a new registration | Done page and audit list the install URL and the repositories |
| A-41 | An installer key upload without a valid claimed state, or for an App not owned by the registered enterprise | Refused, nothing imported |
| A-42 | Two results registering the same slot concurrently | One wins, the other 409 `ALREADY_ONBOARDED`; one registration |

### 17.3 Spikes (M0)

| ID | Question |
|---|---|
| SP-1 | Cloud KMS import of a GitHub App RSA key as `RSA_SIGN_PKCS1_2048_SHA256`; GitHub accepts the JWT; can `importer` be granted per key |
| SP-2 | Same on AWS KMS with `RSA_AES_KEY_WRAP_SHA_256` and `RSASSA_PKCS1_V1_5_SHA_256` |
| SP-3 | `aws/aws-emulator` supports SP-2's calls from the Go SDK, and Lambda behind API Gateway. Status: KMS import and sign verified on the emulator (local, Phase 1); Lambda behind API Gateway is not supported by the emulator and stays open for SP-2 on real AWS |
| SP-4 | GitHub App approval counts toward required reviews |
| SP-5 | GitHub App deletion through the API |
| SP-6 | `DELETE /installation/token` takes effect immediately for current token formats |
| SP-7 | `integrations/github` provider works on OpenTofu from its registry |
| SP-8 | `ref_protected`, `job_workflow_ref`, `job_workflow_sha`, `runner_environment` are present for reusable workflows called from another repository of the same owner |
| SP-9 | Manifest conversion response includes `owner.id` and the granted permissions |
| SP-10 | A GitHub App can enable auto-merge (GraphQL `enablePullRequestAutoMerge`) with `contents: write` and `pull_requests: write` |
| SP-11 | Deployment protection rule answer API, required App permissions, and response time limit |
| SP-12 | Which webhook events report ruleset, branch protection and installation-repository changes for an org and a personal account |
| SP-13 | A required status check can be bound to the `governance` App as expected source on GitHub Free public repositories |
| SP-14 | A repository created with an installation token of an App installed on selected repositories is added to that installation |
| SP-15 | A repository writer cannot create a GitHub-verified commit authored or committed as the Dependabot or Renovate bot, or as `web-flow`, on the bot branch. Until this is confirmed, `deps-approve` is not enabled on real repositories |
| SP-16 | The rules/branches and branches endpoints work with `metadata: read` for Apps; whether the requesting Actions deploy job creates a waiting check run on the deployed SHA; the deployment ref format for Actions tag deployments |
| SP-17 | The manifest flow accepts the names `<login>-<role>` and `<login>-<role>-2`, and two Apps of one owner coexist during a rotation |
| SP-18 | Can an enterprise-owned App be created through the manifest flow? Answered 2026-12-14 by the owner: no. The enterprise owner creates it by hand and uploads its key to the agent's import page (§7.1) |
| SP-19 | GCP and AWS accept the agent's cloud identity token as described in §10 (ID token audience; presigned `GetCallerIdentity`) |

Results of SP-4 to SP-17 (real GitHub, 2026-12-14; SP-18 answered by the owner, SP-19 open until the cloud phase) are in `test/spikes/SP-*.md`. Fourteen pass. What they changed here:

- SP-5 fails: `DELETE /app` answers 404, so GitHub has no API to delete an App. Every App deletion in §7 and §7.1 is a browser step by an admin.
- SP-14 fails: the new repository is not added to the creating App's installation, so §8.1 step 3 adds it before seeding.
- SP-12: org and user owners both deliver `repository_ruleset` and `installation*` events; no branch protection event arrives without a subscription, so §8 watches rulesets only. Only `installation_repositories` `removed` was seen in the spike window; `added`, which the guardrail checks, is re-tested in Phase 3.
- SP-16: `metadata: read` reads both branch endpoints; a waiting deploy has its own `waiting` check run (§9 layer 4 ignores it); a tag deployment has `deployment.ref` as the short tag name (`v0.0.0-sp16`), which v1 rejects.

### 17.4 Verification phases

| Phase | Needs | Covers |
|---|---|---|
| 1. Local | Docker | M1–M8 on fakes and emulators: unit, contract, policy, local end-to-end, trace check, A-01..A-33 except A-22 |
| 2. Real GitHub, no cloud | Public `leniva-ab` test repositories, throwaway test Apps | SP-4..SP-17; broker on the laptop with `cloud: local` (`IBROKER_ALLOW_LOCAL=1`, `mode: combined`, fake signer); webhooks through a tunnel (smee.io) |
| 3. Real GCP | Owner-created dev project with billing and budget | SP-1, dev deploy, real end-to-end, A-22 |

v1 proves GCP on real infrastructure; AWS is **emulator-verified** (SP-2 and SP-3 against `aws/aws-emulator`): the AWS adapters (KMS, DynamoDB, Secrets Manager, CloudWatch Logs) are emulator-verified; Lambda/API Gateway hosting is not (SP-2). A real AWS account is tried within v1, never the owner's work account. The machine's AWS CLI login is never used.

## 18. Milestones

| Milestone | Content | Exit |
|---|---|---|
| M0 | Spikes SP-1..SP-19 | Answers recorded here |
| M1 | Domain, OIDC verifier, policy engine with tests and `explain`, fakes | Unit tests; A-01..A-10, A-16, A-17, A-20 in process |
| M2 | GitHub SCM adapter on the fake | A-14, A-18 |
| M3 | GCP adapters, Cloud Run | Contract tests on emulators |
| M4 | AWS adapters, Lambda | Same contract tests |
| M5 | Onboarding mode, onboarding agent and KMS import | A-12, A-13, A-21, A-34..A-37 locally |
| M6 | Policy repository template, bundle build and attestation, deploy verification | A-19; policy tests in CI |
| M7 | Webhooks: dependency PRs, deployment gate, guardrail events | A-23..A-30 on the fake GitHub |
| M8 | Local end-to-end, flow files, trace check, player on Pages | A-01..A-33 locally except A-22 |
| M9 | OpenTofu modules in `identity-broker`; `identity-broker-deploy` with `envs/gcp-dev` and `envs/aws-dev` | Validate; GCP dev healthy; AWS dev applied to the emulator |
| M10 | `org-config` with repository creation, environments, auto-merge settings and the four deployment layers; `repo-templates` with seed | Clean plans on both tools; a test repository created and seeded |
| M11 | Consumer action; workflows in `shared-workflows` and the policy repository; `platform-manifest` with contract results | Run in test repositories; manifest CI names a deliberately broken step |
| M12 | Real end-to-end on GCP dev, public test repositories | Each role does its job once; A-22 |
| v1.0.0 | Release | M0..M12 pass |
| Later | Real AWS deployment; production environments; sandbox gate; enterprise-owned Apps; GitLab; automated kill switch; per-run token limits | Separate specs |

## 19. Versioning

- One SemVer for broker, image and binary; tags `vX.Y.Z`; version injected at link time, shown in `/healthz` and `ibroker version`. Release files `ibroker_<version>_<os>_<arch>`, image `ghcr.io/leniva-ab/ibroker:<version>`, pinned by digest at deploy. MAJOR: breaking API or policy schema; MINOR: new role kind, adapter or optional field; PATCH: fixes.
- HTTP API under `/v1` with schema compatibility tests.
- Policy `apiVersion: ibroker.policy/v1`.
- Cloud resources labelled `ibroker_version`. Changelog in Keep a Changelog format.

## 20. Decided open items (2026-12-05)

1. `seed.yml` lives in `repo-templates` (§8.1).
2. Seeding is a rule of `org-admin` with target kind `empty-repository`, checked at mint (§8.1). SP-14 failed (2026-12-14): the new repository is added to the org-admin installation first, by the `installer` role (§8.2) on Enterprise Cloud or by an owner admin on Free and Team (§8.1 step 3).
3. Cloud accounts are an operator choice outside the broker design. Phase 3 needs one GCP dev project with billing and a budget (§17.4). Preferred: a Leniva AB GCP organization through Cloud Identity on a company domain; fallback: the owner's personal account. Phases 1 and 2 need no cloud account.

No open decisions remain.

## 21. Left to the builder

Open for Phase 3 (needs a live org and a decision by the owner): the apply-ordering gap of §8.1 step 3. Rulesets for a new repository are created with an `org-admin` token that cannot reach the repository until it is added to the installation, and a new repository without `templates` is never added, nor are other roles' installations. Options: a two-phase apply, or adding every listed repository missing from the installation before apply.

Package layout; JWT handling with the standard library or a library meeting the dependency bar; YAML library; Lambda HTTP shim; cache sizes and TTLs within the limits above.
