mock_provider "google" {
  mock_resource "google_logging_project_sink" {
    defaults = { writer_identity = "serviceAccount:sink@example.iam.gserviceaccount.com" }
  }
}

# The mock provider generates the same value for the same attribute, so the two identities need
# distinct emails or the binding checks would compare equal members.
override_resource {
  target = google_service_account.exchange
  values = { email = "exchange@ibroker-test.iam.gserviceaccount.com" }
}

override_resource {
  target = google_service_account.onboarding
  values = { email = "onboarding@ibroker-test.iam.gserviceaccount.com" }
}

override_resource {
  target = google_service_account.agent
  values = { email = "agent@ibroker-test.iam.gserviceaccount.com" }
}

variables {
  project_id      = "ibroker-test"
  ibroker_version = "v0.0.0-test"
  config_yaml     = "cloud: gcp\n"
  image_digest    = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
  owners = [{
    owner_id = 152985083
    login    = "leniva-ab"
    roles = [
      { role = "release", events = [] },
      { role = "deps-approve", events = ["pull_request"] },
    ]
  }]
}

run "key_names" {
  command = plan

  assert {
    condition = join(",", output.key_refs) == join(",", [
      "152985083-deps-approve",
      "152985083-deps-approve-next",
      "152985083-release",
      "152985083-release-next",
    ])
    error_message = "key refs must be <owner_id>-<role> and <owner_id>-<role>-next for every role"
  }

  assert {
    condition = alltrue([for k, v in google_kms_crypto_key.key :
      v.purpose == "ASYMMETRIC_SIGN" && v.import_only && v.skip_initial_version_creation &&
      v.version_template[0].algorithm == "RSA_SIGN_PKCS1_2048_SHA256"
    ])
    error_message = "keys must be import-only RSA 2048 sign keys with no initial version"
  }
}

run "disabled_role_has_no_key" {
  command = plan

  variables {
    disabled_roles = ["release"]
  }

  assert {
    condition     = join(",", output.key_refs) == "152985083-deps-approve,152985083-deps-approve-next"
    error_message = "a disabled role must get no key"
  }
}

run "webhook_secrets_only_for_webhook_roles" {
  command = plan

  assert {
    condition = toset(keys(google_secret_manager_secret.webhook)) == toset([
      "152985083-deps-approve-webhook",
      "152985083-deps-approve-next-webhook",
    ])
    error_message = "only roles with events get webhook secrets, one per slot"
  }
}

# apply against the mock provider: plan leaves the service account emails unknown
run "key_bindings_exact" {
  command = apply

  override_resource {
    target = google_kms_crypto_key.key["152985083-release"]
    values = { id = "ring/cryptoKeys/152985083-release" }
  }
  override_resource {
    target = google_kms_crypto_key.key["152985083-release-next"]
    values = { id = "ring/cryptoKeys/152985083-release-next" }
  }
  override_resource {
    target = google_kms_crypto_key.key["152985083-deps-approve"]
    values = { id = "ring/cryptoKeys/152985083-deps-approve" }
  }
  override_resource {
    target = google_kms_crypto_key.key["152985083-deps-approve-next"]
    values = { id = "ring/cryptoKeys/152985083-deps-approve-next" }
  }
  override_resource {
    target = google_secret_manager_secret.webhook["152985083-deps-approve-webhook"]
    values = { id = "secrets/152985083-deps-approve-webhook" }
  }
  override_resource {
    target = google_secret_manager_secret.webhook["152985083-deps-approve-next-webhook"]
    values = { id = "secrets/152985083-deps-approve-next-webhook" }
  }

  assert {
    condition     = length(google_kms_crypto_key.key) == 4 && length(toset([for k in google_kms_crypto_key.key : k.id])) == 4
    error_message = "expected four keys with distinct ids"
  }

  # one policy per key, bound to its own key
  assert {
    condition     = toset(keys(google_kms_crypto_key_iam_policy.policy)) == toset(keys(google_kms_crypto_key.key)) && length(google_kms_crypto_key_iam_policy.policy) == length(google_kms_crypto_key.key)
    error_message = "every key needs exactly one policy"
  }

  assert {
    condition     = alltrue([for k, p in google_kms_crypto_key_iam_policy.policy : p.crypto_key_id == google_kms_crypto_key.key[k].id])
    error_message = "each policy must target its own key"
  }

  # the exact policy: both identities sign and describe, nothing else
  assert {
    condition = alltrue([for k, p in google_kms_crypto_key_iam_policy.policy :
      length(jsondecode(p.policy_data).bindings) == 2 &&
      toset([for b in jsondecode(p.policy_data).bindings : b.role]) == toset(["roles/cloudkms.signerVerifier", "roles/cloudkms.viewer"]) &&
      toset(one([for b in jsondecode(p.policy_data).bindings : b.members if b.role == "roles/cloudkms.signerVerifier"])) == toset(["serviceAccount:${google_service_account.exchange.email}", "serviceAccount:${google_service_account.onboarding.email}"]) &&
      toset(one([for b in jsondecode(p.policy_data).bindings : b.members if b.role == "roles/cloudkms.viewer"])) == toset(["serviceAccount:${google_service_account.exchange.email}", "serviceAccount:${google_service_account.onboarding.email}"])
    ])
    error_message = "key policy must be exactly signerVerifier and viewer for exchange and onboarding"
  }

  assert {
    condition     = length(google_kms_key_ring_iam_member.agent_importer) == 0
    error_message = "no key ring importer without the agent"
  }

  assert {
    condition = toset([for k, b in google_secret_manager_secret_iam_member.binding : "${b.role}|${b.member}"]) == toset([
      "roles/secretmanager.secretAccessor|serviceAccount:${google_service_account.exchange.email}",
      "roles/secretmanager.secretAccessor|serviceAccount:${google_service_account.onboarding.email}",
    ]) && length(google_secret_manager_secret_iam_member.binding) == 4
    error_message = "exchange and onboarding read, on both webhook secrets only"
  }

  assert {
    condition     = alltrue([for k, b in google_secret_manager_secret_iam_member.binding : b.secret_id == google_secret_manager_secret.webhook[split("/", k)[0]].id])
    error_message = "each secret binding must target its own secret"
  }

  assert {
    condition     = length(toset([for s in google_secret_manager_secret.webhook : s.id])) == 2
    error_message = "expected two webhook secrets with distinct ids"
  }
}

run "import_alert" {
  command = plan

  assert {
    condition     = strcontains(google_logging_metric.key_import.filter, "CreateImportJob") && strcontains(google_logging_metric.key_import.filter, "ImportCryptoKeyVersion")
    error_message = "the C4 import alert must match import jobs and imports"
  }

  assert {
    condition     = strcontains(google_monitoring_alert_policy.key_import.conditions[0].condition_threshold[0].filter, "user/ibroker-key-import")
    error_message = "the alert policy must watch the import metric"
  }
}

run "cloud_run_shape" {
  command = plan

  assert {
    condition     = alltrue([for s in google_cloud_run_v2_service.service : s.template[0].scaling[0].max_instance_count == 2])
    error_message = "max instances default to 2"
  }

  assert {
    condition = alltrue([for k, s in google_cloud_run_v2_service.service :
      one([for e in s.template[0].containers[0].env : e.value if e.name == "IBROKER_MODE"]) == k
    ])
    error_message = "IBROKER_MODE must match the service"
  }

  assert {
    condition     = alltrue([for s in google_cloud_run_v2_service.service : s.template[0].volumes[0].gcs[0].read_only && s.template[0].containers[0].volume_mounts[0].mount_path == "/etc/ibroker"])
    error_message = "config is a read-only GCS volume at /etc/ibroker"
  }

  assert {
    condition     = alltrue([for s in google_cloud_run_v2_service.service : strcontains(s.template[0].containers[0].image, "/leniva-ab/ibroker@sha256:")])
    error_message = "the image is ghcr.io/leniva-ab/ibroker"
  }

  assert {
    condition     = google_storage_bucket.audit.retention_policy[0].is_locked == false
    error_message = "retention lock is off by default"
  }
}

run "agent_off_by_default" {
  command = plan

  assert {
    condition     = length(google_service_account.agent) + length(google_cloud_run_v2_service.agent) + length(google_cloud_run_v2_service_iam_member.agent_public) + length(google_kms_key_ring_iam_member.agent_importer) + length(google_project_iam_custom_role.agent_version_create) + length(google_storage_bucket.agent_config) + length(google_storage_bucket_object.agent_config) + length(google_storage_bucket_iam_member.agent_config_reader) == 0
    error_message = "the agent and its IAM exist only when onboarding_agent is true"
  }

  assert {
    condition     = output.agent_url == null && output.agent_identity == null
    error_message = "agent outputs are null while the agent is off"
  }

  assert {
    condition     = length(google_cloud_run_v2_service.service) == 2
    error_message = "only exchange and onboarding run without the agent"
  }
}

run "agent_on_creates_import_only_identity" {
  command = apply

  variables {
    onboarding_agent  = true
    agent_config_yaml = "agent:\n  owner_id: 152985083\n"
  }

  override_resource {
    target = google_kms_crypto_key.key["152985083-release"]
    values = { id = "ring/cryptoKeys/152985083-release" }
  }
  override_resource {
    target = google_kms_crypto_key.key["152985083-release-next"]
    values = { id = "ring/cryptoKeys/152985083-release-next" }
  }
  override_resource {
    target = google_kms_crypto_key.key["152985083-deps-approve"]
    values = { id = "ring/cryptoKeys/152985083-deps-approve" }
  }
  override_resource {
    target = google_kms_crypto_key.key["152985083-deps-approve-next"]
    values = { id = "ring/cryptoKeys/152985083-deps-approve-next" }
  }
  override_resource {
    target = google_secret_manager_secret.webhook["152985083-deps-approve-webhook"]
    values = { id = "secrets/152985083-deps-approve-webhook" }
  }
  override_resource {
    target = google_secret_manager_secret.webhook["152985083-deps-approve-next-webhook"]
    values = { id = "secrets/152985083-deps-approve-next-webhook" }
  }
  override_resource {
    target = google_project_iam_custom_role.agent_version_create[0]
    values = { id = "projects/ibroker-test/roles/ibroker_agent_version_create" }
  }

  assert {
    condition     = output.agent_identity == "agent@ibroker-test.iam.gserviceaccount.com" && output.agent_url != null
    error_message = "agent outputs feed owner.yaml onboarding_agent"
  }

  # on every slot key the agent holds importer and version create, and nothing else
  assert {
    condition = alltrue([for k, p in google_kms_crypto_key_iam_policy.policy :
      toset([for b in jsondecode(p.policy_data).bindings : b.role if contains(b.members, "serviceAccount:${google_service_account.agent[0].email}")]) == toset(["roles/cloudkms.importer", "projects/ibroker-test/roles/ibroker_agent_version_create"]) &&
      alltrue([for b in jsondecode(p.policy_data).bindings : b.members == ["serviceAccount:${google_service_account.agent[0].email}"] if contains(b.members, "serviceAccount:${google_service_account.agent[0].email}")])
    ])
    error_message = "the agent holds exactly importer and key version create on every slot key, and no sign or view"
  }

  assert {
    condition     = google_project_iam_custom_role.agent_version_create[0].permissions == toset(["cloudkms.cryptoKeyVersions.create", "cloudkms.cryptoKeyVersions.get", "cloudkms.cryptoKeyVersions.list"])
    error_message = "the custom role carries version create, get and list alone (no sign, no use)"
  }

  # the only ring-level grant is the importer CreateImportJob needs
  assert {
    condition     = google_kms_key_ring_iam_member.agent_importer[0].role == "roles/cloudkms.importer" && google_kms_key_ring_iam_member.agent_importer[0].member == "serviceAccount:${google_service_account.agent[0].email}"
    error_message = "the agent holds importer on the key ring for CreateImportJob"
  }

  # secret version add on the slot secrets only
  assert {
    condition     = toset([for k, b in google_secret_manager_secret_iam_member.binding : b.secret_id if b.member == "serviceAccount:${google_service_account.agent[0].email}"]) == toset(["secrets/152985083-deps-approve-webhook", "secrets/152985083-deps-approve-next-webhook"]) && alltrue([for k, b in google_secret_manager_secret_iam_member.binding : b.role == "roles/secretmanager.secretVersionAdder" if b.member == "serviceAccount:${google_service_account.agent[0].email}"])
    error_message = "the agent adds versions to the two slot secrets and holds nothing else on secrets"
  }

  # no project-level role and no broker bucket access for the agent
  assert {
    condition     = alltrue([for k, b in google_project_iam_member.datastore_user : b.member != "serviceAccount:${google_service_account.agent[0].email}"]) && alltrue([for k, b in google_project_iam_member.log_writer : b.member != "serviceAccount:${google_service_account.agent[0].email}"]) && alltrue([for k, b in google_storage_bucket_iam_member.config_reader : b.member != "serviceAccount:${google_service_account.agent[0].email}"])
    error_message = "the agent holds no project role and no read of the broker config"
  }

  assert {
    condition     = google_storage_bucket_iam_member.agent_config_reader[0].bucket == google_storage_bucket.agent_config[0].name && google_storage_bucket_iam_member.agent_config_reader[0].role == "roles/storage.objectViewer"
    error_message = "the agent reads only its own config bucket"
  }

  assert {
    condition     = one([for e in google_cloud_run_v2_service.agent[0].template[0].containers[0].env : e.value if e.name == "IBROKER_MODE"]) == "onboarding-agent" && google_cloud_run_v2_service.agent[0].template[0].service_account == google_service_account.agent[0].email && google_cloud_run_v2_service.agent[0].ingress == "INGRESS_TRAFFIC_ALL"
    error_message = "the agent runs in onboarding-agent mode as its own identity, public by default"
  }
}

run "agent_ingress_restricted" {
  command = plan

  variables {
    onboarding_agent  = true
    agent_config_yaml = "agent:\n  owner_id: 152985083\n"
    agent_ingress     = "internal"
  }

  assert {
    condition     = google_cloud_run_v2_service.agent[0].ingress == "INGRESS_TRAFFIC_INTERNAL_ONLY"
    error_message = "agent_ingress internal restricts the service"
  }
}

run "agent_requires_config" {
  command = plan

  variables {
    onboarding_agent = true
  }

  expect_failures = [google_cloud_run_v2_service.agent]
}

run "broker_has_no_import" {
  command = apply

  variables {
    onboarding_agent  = true
    agent_config_yaml = "agent:\n  owner_id: 152985083\n"
  }

  override_resource {
    target = google_project_iam_custom_role.agent_version_create[0]
    values = { id = "projects/ibroker-test/roles/ibroker_agent_version_create" }
  }

  # A-38: neither the exchange nor the onboarding identity holds import or secret-version-add anywhere
  assert {
    condition = alltrue(flatten([for k, p in google_kms_crypto_key_iam_policy.policy : [
      for b in jsondecode(p.policy_data).bindings : !contains(["roles/cloudkms.importer", "roles/cloudkms.admin", "projects/ibroker-test/roles/ibroker_agent_version_create"], b.role)
      if contains(b.members, "serviceAccount:${google_service_account.exchange.email}") || contains(b.members, "serviceAccount:${google_service_account.onboarding.email}")
    ]]))
    error_message = "no key policy grants import to exchange or onboarding"
  }

  assert {
    condition = alltrue([for k, b in google_secret_manager_secret_iam_member.binding : b.role == "roles/secretmanager.secretAccessor"
    if b.member == "serviceAccount:${google_service_account.exchange.email}" || b.member == "serviceAccount:${google_service_account.onboarding.email}"])
    error_message = "exchange and onboarding only read secrets"
  }

  assert {
    condition     = google_kms_key_ring_iam_member.agent_importer[0].member != "serviceAccount:${google_service_account.exchange.email}" && google_kms_key_ring_iam_member.agent_importer[0].member != "serviceAccount:${google_service_account.onboarding.email}"
    error_message = "the key ring importer is not a broker identity"
  }
}
