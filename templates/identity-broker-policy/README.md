# identity-broker-policy

Template for an owner's private policy repository for `ibroker`. Copy it into
`<owner>/identity-broker-policy`, replace the placeholders below, and merge through reviewed PRs.

## Layout

- `owner.yaml`: owner ID, login and the trusted workflow repositories (by ID).
- `policies/<role>.yaml`: rules per role. `apps/<role>.yaml`: App manifest per role.
- The installer is opt-in (Enterprise Cloud only). Its files are in `templates/identity-broker-policy-optional/installer/` (`installer.yaml`, `cases.yaml`). Copy `installer.yaml` to `policies/installer.yaml` and `cases.yaml` to `tests/installer/cases.yaml` in the policy repo, and set `enterprise` in `owner.yaml`. There is no `apps/installer.yaml`: an enterprise owner creates the installer App by hand, and its rules target `enterprise`. Without an installer App, the agent's done page lists the install URL and repositories of each new App.
- `tests/<role>/cases.yaml`: allow and deny cases. Every rule needs at least one of each.
- `.github/workflows/ci.yml`: `ibroker policy validate` and `ibroker policy test`.
- `.github/workflows/release.yml`: on push to `main`, builds, attests and releases
  `policy-bundle-<sha>.tar.gz`.
- `.github/workflows/onboard.yml`: asks the broker for a one-time App creation URL.
- `.github/workflows/pr-author.yml`: opens a PR in a target repository from `sync/<repository>/`.

## Placeholders to replace

All numeric IDs are placeholders that load but match nothing real.

| Where | Placeholder | Replace with |
|---|---|---|
| `owner.yaml` `owner_id` | `9000001` | ID of the owner (user or organization) |
| `owner.yaml` `login` | `leniva-ab` | Owner login (also in every `job_workflow_ref`, App name and CODEOWNERS entry) |
| `owner.yaml` repository `identity-broker-policy` | `1000001` | ID of this repository |
| `owner.yaml` repository `shared-workflows` | `1000002` | ID of `shared-workflows` |
| `owner.yaml` repository `repo-templates` | `1000003` | ID of `repo-templates` |
| `policies/org-admin.yaml`, `tests/org-admin` `repository_id` | `2000001` | ID of `org-config` |
| `policies/pr-author.yaml`, `policies/deploy-gate.yaml` target `platform-app` | `2000002` | ID of each target repository |
| `policies/reporter.yaml` target `platform-manifest` | `2000004` | ID of `platform-manifest` |
| `tests/**` `repository_id` | `3000001` and others | IDs used by your cases |
| `CODEOWNERS` | `@leniva-ab/platform-admins` | Your admin team or user |

Look IDs up with `gh api`:

```sh
gh api users/<login> --jq .id                    # or: gh api orgs/<login> --jq .id
gh api repos/<owner>/<repo> --jq .id
```

## Repository variables and environments

Set these in the policy repository:

- `IBROKER_VERSION`: release tag of `leniva-ab/identity-broker`, for example `v1.2.3`.
  The workflows download `ibroker_<version without v>_linux_amd64`.
- `IBROKER_SHA256`: SHA-256 of that binary. The workflows fail when it is missing or differs.
- `IBROKER_AUDIENCE`, `IBROKER_ONBOARDING_URL`: audience and base URL of the onboarding service.
- `IBROKER_RELEASE_ENABLED`: set to `false` to skip the `release.yml` job, for example where
  artifact attestation is unavailable. Unset or any other value runs it.
- `IBROKER_URL`: broker base URL, used by the `pr-author.yml` token step.
- Environment `onboarding`: required reviewers (on a free personal account the owner as the only actor) and deployment branches restricted to `main`.

## pr-author workflow

Run `pr-author.yml` by hand on `main` with these inputs:

- `repository`: target repository name, without the owner. Its files must be in `sync/<repository>/`;
  the run fails when that directory is missing or equals the target's default branch.
- `title`, `body`: pull request title and body.

It gets a `pr-author` token scoped to that repository, copies `sync/<repository>/` onto a fresh
checkout of the default branch, pushes branch `ibroker/pr-author/<run id>` and opens the PR.

## Rules worth knowing

- Webhook roles (`deps-approve`, `deploy-gate`, `org-admin`) ship with webhook URL
  `https://ibroker.example.invalid/v1/webhooks/github`. Onboarding replaces it with the broker's
  `PublicURL`. All other manifests have webhooks off.
- Every manifest asks for `metadata: read`. `org-admin` also asks for `organization_administration: read`.
- `deploy-gate` rules cover branch refs only. Tag deployments are rejected in v1.
- `job_workflow_ref` values must point into a trusted workflow repository at `@refs/heads/main`.

## Release and verification

`release.yml` attests the bundle with GitHub artifact attestations. Verify before deploying:

```sh
gh attestation verify policy-bundle-<sha>.tar.gz --repo <owner>/identity-broker-policy \
  --signer-workflow <owner>/identity-broker-policy/.github/workflows/release.yml \
  --source-ref refs/heads/main --deny-self-hosted-runners
```

Protect `main` with a ruleset that requires the `ci` check (the job name in `ci.yml`) and CODEOWNERS review.
