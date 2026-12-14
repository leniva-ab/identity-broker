# modules/gcp

Broker infrastructure on GCP: a key ring with one import-only signing key per (owner, role) slot,
Firestore, webhook secrets, two service accounts, two Cloud Run v2 services and an audit log sink to a
bucket with a retention policy. Inputs, outputs and defaults are in `variables.tf` and `outputs.tf`.

- Key refs, slots and webhook secrets follow SPEC 7.1 and 10: `<owner_id>-<role>` and `<owner_id>-<role>-next`,
  plus `<key_ref>-webhook` for every slot of a role with events. `disabled_roles` removes a role entirely.
- No import job is declared: the agent creates its own (`RSA_OAEP_3072_SHA256_AES_256`, software protection). `CreateImportJob`
  has the key ring as its parent, so the agent holds `roles/cloudkms.importer` on the key ring while it exists, and a log-based
  alert fires on every import job or import.
- Each key has a complete IAM policy (`google_kms_crypto_key_iam_policy`): `signerVerifier` and `viewer` for exchange and onboarding (onboarding signs and describes). Both hold `secretAccessor` on webhook secrets. Neither broker identity can import or add a secret version (A-38); `tests/plan.tftest.hcl` pins this.
- On-demand agent: `onboarding_agent` (default `false`) creates a service account, a Cloud Run service running the broker image with `IBROKER_MODE=onboarding-agent`, and the agent's config (`agent_config_yaml`, required, in its own bucket). The agent is the only identity with the key-ring `roles/cloudkms.importer`, a custom role for key version create/get/list on the slot keys (in each key policy), and `secretVersionAdder` on the slot webhook secrets. Outputs `agent_url` and `agent_identity` go into owner.yaml `onboarding_agent`; both are `null` while the agent is off.
  Flow: apply with `onboarding_agent = true`, onboard or rotate, apply with `false`, which removes the service, its bindings and its config bucket.
  The service is public by default (`agent_ingress = "all"`, invoker `allUsers`) because the admin's browser must reach it; the flow is authenticated by the onboarding state and the broker's claim check of the agent's identity. Set `agent_ingress` to `internal-and-cloud-load-balancing` or `internal` when a load balancer or VPN fronts it.
- `image_digest` is required and exists only after a release. The image is pulled through an Artifact Registry remote repository for `https://ghcr.io`.
- `config.yaml` and the bundles go to a bucket mounted read-only at `/etc/ibroker`.
- `audit_retention_locked` is irreversible; keep it `false` in dev.
- Validated only: nothing in v1 applies this module to real GCP.

Test with `make iac-test`.

The key-ring importer scope and the import alert filter are unverified until spike SP-1 (see `../../EMULATOR.md`).
