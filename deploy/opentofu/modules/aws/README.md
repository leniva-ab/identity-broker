# modules/aws

Broker infrastructure on AWS: one external-origin KMS key per (owner, role) slot, DynamoDB state,
webhook secrets, the audit log group and an Object Lock export bucket, and (behind `compute_enabled`)
two arm64 Lambdas on an HTTP API. Inputs, outputs and defaults are in `variables.tf` and `outputs.tf`.

- Key refs, slots and webhook secrets follow SPEC 7.1 and 10: `<owner_id>-<role>` and `<owner_id>-<role>-next`,
  plus `<key_ref>-webhook` for every slot of a role with events. `disabled_roles` removes a role entirely.
- The provider models `origin = EXTERNAL` as `aws_kms_external_key`; keys stay `PendingImport` until onboarding imports the App key.
- `compute_enabled = false` skips Lambda, API Gateway and the function log groups (the emulator has none of them, see `../../EMULATOR.md`).
- `lambda_zip` is required when compute is on: a zip with the broker as `bootstrap` (provided.al2023, arm64). Nothing in v1 builds or deploys it.
- The config layer (`config_yaml` and `bundles`) is staged under `<root>/.ibroker-layer` at apply time and mounted at `/opt/ibroker`.
- Each key has an explicit policy (SPEC 10): the account root administers it (no Sign, no import), the exchange and onboarding roles get `kms:Sign` and `kms:DescribeKey`. Neither can import or write secrets (A-38). Identity policies grant no KMS. The roles always exist because the key policies name them; `tests/plan.tftest.hcl` pins the exact action sets.
- Exchange and onboarding can only `GetSecretValue` on the pre-created webhook secrets.
- On-demand agent: `onboarding_agent` (default `false`) creates an IAM role and a Lambda with a function URL (auth `NONE`: the admin's browser calls it, and the flow is authenticated by the onboarding state and the broker's claim check of the role ARN). The role is the only identity with `kms:GetParametersForImport`, `kms:ImportKeyMaterial` and `kms:DescribeKey` (an `AgentImport` statement in each slot key policy) and `secretsmanager:PutSecretValue` on the slot webhook secrets. The Lambda runs `IBROKER_MODE=onboarding-agent` with `agent_config_yaml` in its own layer. Outputs `agent_url` and `agent_identity` go into owner.yaml `onboarding_agent`.
  The agent does not depend on `compute_enabled` (a SaaS owner deploys keys and the agent without broker compute); `lambda_zip` and `agent_config_yaml` are required. Flow: apply with `onboarding_agent = true`, onboard or rotate, apply with `false`, which removes the role, the statement and the Lambda. Lambda log access is limited to `/aws/lambda/<function>`.
- Both URL outputs are the same HTTP API, split by route.

Test with `make iac-test`; the emulator apply is `make iac-emulator-aws`.
