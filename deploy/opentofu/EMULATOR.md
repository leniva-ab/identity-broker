# Applying modules/aws to the AWS emulator

`make iac-emulator-aws` runs `test/aws-emulator/run.sh`: it starts the pinned `aws/aws-emulator` through
compose, applies `modules/aws` with `compute_enabled = false`, then requires `tofu plan -detailed-exitcode`
to exit 0 (a second apply plans zero changes, SPEC 10). Credentials are random per run, no shared AWS
files reach tofu, the provider endpoints are loopback only, and the emulator is always removed.

Checked 2026-12-13 against emulator 1.0.1218:

| Service | Result |
|---|---|
| KMS (external-origin key, alias) | applies, no drift |
| DynamoDB (on-demand, TTL) | applies, no drift |
| Secrets Manager | applies, no drift |
| CloudWatch Logs | applies, no drift |
| S3 (Object Lock, public access block, bucket policy) | applies, no drift |
| STS (caller identity) | applies, no drift |
| IAM (roles, inline policies) | applies, no drift; the key policies name both roles |
| Lambda, API Gateway | not supported (SP-3); gated behind `compute_enabled`, validated by `tofu test` only |

`envs/aws-dev` in `identity-broker-deploy` applies the same module the same way.

## Not verified against any real cloud

Left for SP-1, not guessed at:

- GCP: whether `roles/cloudkms.importer` on the key ring is enough for `CreateImportJob` and `ImportCryptoKeyVersion`,
  or a per-key binding works (C4).
- GCP: the key-import log metric and alert (`resource.type="global"`, the audit log filter) are untested.
- AWS: key policies that name roles are only checked by the emulator, not by real KMS policy validation.
