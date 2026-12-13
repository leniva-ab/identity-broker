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
run "exchange_cannot_import" {
  command = apply

  # positive twin: the exchange identity signs with every key, so the negative checks cannot pass vacuously
  assert {
    condition = toset([for b in google_kms_crypto_key_iam_member.binding : b.crypto_key_id
      if b.role == "roles/cloudkms.signerVerifier" && b.member == "serviceAccount:${google_service_account.exchange.email}"
    ]) == toset([for k in google_kms_crypto_key.key : k.id])
    error_message = "exchange must hold signerVerifier on every key"
  }

  assert {
    condition = toset([for b in google_kms_crypto_key_iam_member.binding : b.crypto_key_id
      if b.role == "roles/cloudkms.viewer" && b.member == "serviceAccount:${google_service_account.exchange.email}"
    ]) == toset([for k in google_kms_crypto_key.key : k.id])
    error_message = "exchange must hold viewer on every key"
  }

  assert {
    condition = length([for b in google_kms_crypto_key_iam_member.binding : b
      if b.member == "serviceAccount:${google_service_account.exchange.email}" && b.role == "roles/cloudkms.importer"
    ]) == 0 && google_kms_key_ring_iam_member.onboarding_importer.member != "serviceAccount:${google_service_account.exchange.email}"
    error_message = "exchange must not hold the importer role"
  }

  assert {
    condition = alltrue([for b in google_secret_manager_secret_iam_member.binding :
      b.role == "roles/secretmanager.secretAccessor" if b.member == "serviceAccount:${google_service_account.exchange.email}"
    ]) && length([for b in google_secret_manager_secret_iam_member.binding : b if b.member == "serviceAccount:${google_service_account.exchange.email}"]) == 2
    error_message = "exchange reads, and only reads, the two webhook secrets"
  }
}

run "onboarding_cannot_sign" {
  command = apply

  assert {
    condition     = google_kms_key_ring_iam_member.onboarding_importer.role == "roles/cloudkms.importer" && google_kms_key_ring_iam_member.onboarding_importer.member == "serviceAccount:${google_service_account.onboarding.email}"
    error_message = "onboarding must hold importer on the key ring"
  }

  assert {
    condition = toset([for b in google_kms_crypto_key_iam_member.binding : b.crypto_key_id
      if b.role == "roles/cloudkms.viewer" && b.member == "serviceAccount:${google_service_account.onboarding.email}"
    ]) == toset([for k in google_kms_crypto_key.key : k.id])
    error_message = "onboarding must hold viewer on every key"
  }

  assert {
    condition = length([for b in google_kms_crypto_key_iam_member.binding : b
      if b.member == "serviceAccount:${google_service_account.onboarding.email}" && b.role == "roles/cloudkms.signerVerifier"
    ]) == 0
    error_message = "onboarding must not hold signerVerifier"
  }

  assert {
    condition = alltrue([for b in google_secret_manager_secret_iam_member.binding :
      b.role == "roles/secretmanager.secretVersionAdder" if b.member == "serviceAccount:${google_service_account.onboarding.email}"
    ]) && length([for b in google_secret_manager_secret_iam_member.binding : b if b.member == "serviceAccount:${google_service_account.onboarding.email}"]) == 2
    error_message = "onboarding adds versions to, and only to, the two webhook secrets"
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
    condition     = google_storage_bucket.audit.retention_policy[0].is_locked == false
    error_message = "retention lock is off by default"
  }
}
