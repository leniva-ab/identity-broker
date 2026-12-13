# modules/gcp

Broker infrastructure on GCP: a key ring with one import-only signing key per (owner, role) slot,
Firestore, webhook secrets, two service accounts, two Cloud Run v2 services and an audit log sink to a
bucket with a retention policy. Inputs, outputs and defaults are in `variables.tf` and `outputs.tf`.

- Key refs, slots and webhook secrets follow SPEC 7.1 and 10: `<owner_id>-<role>` and `<owner_id>-<role>-next`,
  plus `<key_ref>-webhook` for every slot of a role with events. `disabled_roles` removes a role entirely.
- No import job is declared: the broker creates its own (`RSA_OAEP_3072_SHA256_AES_256`, software protection). `CreateImportJob`
  has the key ring as its parent, so onboarding holds `roles/cloudkms.importer` on the key ring and a log-based
  alert fires on every import job or import. Per-key `roles/cloudkms.viewer` stays per key.
- Each key has a complete IAM policy (`google_kms_crypto_key_iam_policy`): `signerVerifier` for exchange alone and `viewer` to exchange and onboarding. Exchange also holds `secretAccessor` on webhook secrets; onboarding `secretVersionAdder`. `tests/plan.tftest.hcl` pins both.
- `image_digest` is required and exists only after a release. The image is pulled through an Artifact Registry remote repository for `https://ghcr.io`.
- `config.yaml` and the bundles go to a bucket mounted read-only at `/etc/ibroker`.
- `audit_retention_locked` is irreversible; keep it `false` in dev.
- Validated only: nothing in v1 applies this module to real GCP.

Test with `make iac-test`.

The key-ring importer scope and the import alert filter are unverified until spike SP-1 (see `../../EMULATOR.md`).
