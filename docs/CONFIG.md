---
type: Reference
title: Operator configuration reference
description: Every key of the broker's deployment config file and every environment variable ibroker serve reads or refuses.
status: draft
---

# Operator configuration reference

`ibroker serve` reads one YAML file named by `IBROKER_CONFIG`. Unknown keys, a second YAML document and an empty file are errors. The broker validates the file and every pinned bundle before it listens, and exits on the first problem. Defaults come from the code (`internal/config`); the SPEC (§10.1) says who owns the file.

## Config file

| Key | Required | Default | Meaning |
|---|---|---|---|
| `cloud` | yes | none | `gcp`, `aws` or `local`. `local` keeps keys, state and secrets in memory and needs `IBROKER_ALLOW_LOCAL=1`; it is for a laptop broker and tests, never production. |
| `mode` | yes | none | `exchange` (token exchange and webhooks), `onboarding` (App registration, rotation, promotion) or `combined` (both route sets from one process and one set of adapters; allowed only with `cloud: local`). `IBROKER_MODE` overrides it. |
| `audience` | yes | none | The `aud` every OIDC token must carry. |
| `public_url` | in `onboarding` and `combined` | none | The broker's public base URL. It becomes the App manifest's URL and webhook URL; the redirect URL is the owner's agent URL from owner.yaml. Must be `https`; `http` loopback is allowed on `cloud: local`. |
| `webhook_url` | no | `public_url` + `/v1/webhooks/github` | Overrides the App manifest webhook URL, for a laptop broker behind a webhook relay. Only allowed with `cloud: local`. Must be `https`. |
| `oidc_issuer` | no | `https://token.actions.githubusercontent.com` | Expected `iss` of OIDC tokens. |
| `jwks_url` | no | `<oidc_issuer>/.well-known/jwks` | Where the verifier fetches signing keys. |
| `github_api` | no | `https://api.github.com` | GitHub API base URL (for GitHub Enterprise or a fake). |
| `github_web` | no | `https://github.com` | GitHub web base URL; the onboarding page posts the manifest here. |
| `disabled_roles` | no | empty | Roles (SPEC §6) the broker refuses for every owner: `ROLE_DISABLED`. Unknown names are an error. |
| `deps_author_user_ids` | no | empty | GitHub user IDs of the Dependabot or Renovate bots whose PRs `deps-approve` may approve. Empty means nothing is approved. |
| `owners` | yes in practice | empty | The owners the broker serves. A token from any other owner is `OWNER_NOT_TRUSTED`. |
| `gcp` | when `cloud: gcp` | none | See below. |
| `aws` | when `cloud: aws` | none | See below. |

All URLs must be `https`. Only `cloud: local` also accepts `http` on `127.0.0.1` or `localhost`.

### `owners[*]`

| Key | Required | Meaning |
|---|---|---|
| `owner_id` | yes | GitHub account ID (`repository_owner_id`). Unique. |
| `login` | yes | Account login; names the Apps (`<login>-<role>`) and the organization settings URL. |
| `kind` | yes | `organization` or `user`. |
| `policy_repository_id` | yes | ID of the owner's `identity-broker-policy` repository. |
| `bundle_path` | yes | Path of the owner's signed policy bundle archive. |
| `bundle_sha256` | yes | 64 lowercase hex characters. The broker refuses a bundle whose hash differs. |
| `onboarding.workflow_ref` | yes | The `job_workflow_ref` that may start onboarding. |
| `onboarding.environment` | one of | The environment the onboarding job must run in. |
| `onboarding.actor_id` | one of | The owner admin's actor ID, for plans without environment reviewers (free personal accounts). The run must be on a protected ref or have this actor ID, so set it even with an environment when the ref may be unprotected. |

### `gcp`

| Key | Required | Meaning |
|---|---|---|
| `project` | yes | Project of Firestore, Secret Manager and Logging. |
| `key_ring` | yes | Full path `projects/P/locations/L/keyRings/R`. |
| `firestore_prefix` | no | Prefix of the Firestore collection names. |
| `log_name` | no | Audit log name; default `ibroker-audit`. |

### `aws`

| Key | Required | Meaning |
|---|---|---|
| `region` | yes | AWS region. |
| `table` | yes | DynamoDB table name. |
| `log_group` | yes | CloudWatch Logs group of the audit log. |
| `log_stream` | no | Log stream; default `ibroker-audit`. |
| `endpoint` | no | Overrides every service endpoint. For emulators only; needs `IBROKER_ALLOW_EMULATOR=1`. KMS keys are found by the alias `alias/<key_ref>`. |

## Environment variables

| Variable | Effect |
|---|---|
| `IBROKER_CONFIG` | Path of the config file. Required. |
| `IBROKER_MODE` | Overrides `mode` in the file. |
| `PORT` | TCP port to listen on; default `8080`. Ignored under Lambda. |
| `AWS_LAMBDA_RUNTIME_API` | Set by Lambda; makes `serve` use the Lambda runtime shim instead of a TCP listener. |
| `IBROKER_ALLOW_LOCAL` | Must be exactly `1` to start with `cloud: local`. The broker prints a warning on start, writes each audit record as one JSON line to stderr, and loses all state on exit. |
| `IBROKER_ALLOW_EMULATOR` | Must be exactly `1` to use an emulator: a `*_EMULATOR_HOST` variable on GCP, `aws.endpoint` on AWS, or the GCP test fakes. |
| `IBROKER_TEST_ONLY_GCP_FAKES` | Exactly `1` swaps KMS, Secret Manager and Logging for stand-ins on the Firestore emulator (compose tests only). It also needs `IBROKER_ALLOW_EMULATOR=1` and `FIRESTORE_EMULATOR_HOST`. Any other non-empty value is refused. |
| `IBROKER_TEST_ONLY_AGENT_IDENTITY` | Exactly `1` makes the onboarding broker accept, and the agent send, a fake issuer's token as the agent's cloud identity (compose tests only). It needs `IBROKER_ALLOW_EMULATOR=1` and, on GCP, `IBROKER_TEST_ONLY_GCP_FAKES=1` with `FIRESTORE_EMULATOR_HOST`, on AWS `aws.endpoint`; it is refused with `cloud: local`. It prints a TEST ONLY warning on start. |

Refused on purpose, so a production start cannot talk to an emulator or a stray credential chain:

- `FIRESTORE_EMULATOR_HOST`, `PUBSUB_EMULATOR_HOST`, `STORAGE_EMULATOR_HOST`, `SPANNER_EMULATOR_HOST`, `BIGTABLE_EMULATOR_HOST` and `DATASTORE_EMULATOR_HOST` with `cloud: gcp`, unless `IBROKER_ALLOW_EMULATOR=1`.
- `AWS_ENDPOINT_URL` and every `AWS_ENDPOINT_URL_*` with `cloud: aws`, always; set `aws.endpoint` instead.
- `AWS_CA_BUNDLE` with `cloud: aws`, unless `IBROKER_ALLOW_EMULATOR=1`.
- `aws.endpoint` without `IBROKER_ALLOW_EMULATOR=1`, and `IBROKER_ALLOW_EMULATOR=1` on AWS without `aws.endpoint`.

## Logs

The broker writes structured JSON log lines (`log/slog`) to stderr. A denial line carries `audit_id`, `reason`, `matcher`, `role`, `owner_id` and `error_class` (the type of the underlying error, plus `unavailable` or `not_found`). It never carries error text, tokens, keys or secrets. On `cloud: local` the audit records go to the same stream, one JSON object per line.
