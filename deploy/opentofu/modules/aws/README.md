# modules/aws

Broker infrastructure on AWS: one external-origin KMS key per (owner, role) slot, DynamoDB state,
webhook secrets, the audit log group and an Object Lock export bucket, and (behind `compute_enabled`)
two arm64 Lambdas on an HTTP API. Inputs, outputs and defaults are in `variables.tf` and `outputs.tf`.

- Key refs, slots and webhook secrets follow SPEC 7.1 and 10: `<owner_id>-<role>` and `<owner_id>-<role>-next`,
  plus `<key_ref>-webhook` for every slot of a role with events. `disabled_roles` removes a role entirely.
- The provider models `origin = EXTERNAL` as `aws_kms_external_key`; keys stay `PendingImport` until onboarding imports the App key.
- `compute_enabled = false` skips Lambda, API Gateway and their IAM (the emulator has none of them, see `../../EMULATOR.md`).
- `lambda_zip` is required when compute is on: a zip with the broker as `bootstrap` (provided.al2023, arm64). Nothing in v1 builds or deploys it.
- The config layer (`config_yaml` and `bundles`) is staged under `<root>/.ibroker-layer` at apply time and mounted at `/opt/ibroker`.
- Exchange can only `kms:Sign` and `kms:DescribeKey` on the key ARNs; onboarding can only `kms:GetParametersForImport`, `kms:ImportKeyMaterial` and `kms:DescribeKey`. `tests/plan.tftest.hcl` pins both.
- Both URL outputs are the same HTTP API, split by route.

Test with `make iac-test`; the emulator apply is `make iac-emulator-aws`.
