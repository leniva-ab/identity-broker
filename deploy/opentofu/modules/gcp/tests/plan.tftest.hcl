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

  # the exact policy: signerVerifier is exchange alone, viewer is both, nothing else
  assert {
    condition = alltrue([for k, p in google_kms_crypto_key_iam_policy.policy :
      length(jsondecode(p.policy_data).bindings) == 2 &&
      toset([for b in jsondecode(p.policy_data).bindings : b.role]) == toset(["roles/cloudkms.signerVerifier", "roles/cloudkms.viewer"]) &&
      toset(one([for b in jsondecode(p.policy_data).bindings : b.members if b.role == "roles/cloudkms.signerVerifier"])) == toset(["serviceAccount:${google_service_account.exchange.email}"]) &&
      toset(one([for b in jsondecode(p.policy_data).bindings : b.members if b.role == "roles/cloudkms.viewer"])) == toset(["serviceAccount:${google_service_account.exchange.email}", "serviceAccount:${google_service_account.onboarding.email}"])
    ])
    error_message = "key policy must be exactly exchange signerVerifier plus both viewers"
  }

  assert {
    condition     = google_kms_key_ring_iam_member.onboarding_importer.role == "roles/cloudkms.importer" && google_kms_key_ring_iam_member.onboarding_importer.member == "serviceAccount:${google_service_account.onboarding.email}"
    error_message = "onboarding holds importer on the key ring (C4), and only onboarding"
  }

  assert {
    condition = toset([for k, b in google_secret_manager_secret_iam_member.binding : "${b.role}|${b.member}"]) == toset([
      "roles/secretmanager.secretAccessor|serviceAccount:${google_service_account.exchange.email}",
      "roles/secretmanager.secretVersionAdder|serviceAccount:${google_service_account.onboarding.email}",
    ]) && length(google_secret_manager_secret_iam_member.binding) == 4
    error_message = "exchange reads and onboarding adds versions, on both webhook secrets only"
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
