resource "google_service_account" "exchange" {
  account_id   = "${var.name_prefix}-exchange"
  display_name = "identity-broker exchange"
}

resource "google_service_account" "onboarding" {
  account_id   = "${var.name_prefix}-onboarding"
  display_name = "identity-broker onboarding"
}

locals {
  key_bindings = merge([
    for ref in local.key_refs : {
      "${ref}/exchange/signerVerifier" = { key = ref, member = local.exchange_member, role = "roles/cloudkms.signerVerifier" }
      "${ref}/exchange/viewer"         = { key = ref, member = local.exchange_member, role = "roles/cloudkms.viewer" }
      "${ref}/onboarding/viewer"       = { key = ref, member = local.onboarding_member, role = "roles/cloudkms.viewer" }
    }
  ]...)

  secret_bindings = merge([
    for ref in local.webhook_refs : {
      "${ref}/exchange"   = { secret = ref, member = local.exchange_member, role = "roles/secretmanager.secretAccessor" }
      "${ref}/onboarding" = { secret = ref, member = local.onboarding_member, role = "roles/secretmanager.secretVersionAdder" }
    }
  ]...)
}

resource "google_kms_crypto_key_iam_member" "binding" {
  for_each = local.key_bindings

  crypto_key_id = google_kms_crypto_key.key[each.value.key].id
  role          = each.value.role
  member        = each.value.member
}

# CreateImportJob has the key ring as its parent, so a per-key binding cannot authorize it
# (SPEC 10 fallback). The import alert in audit.tf covers the wider scope.
resource "google_kms_key_ring_iam_member" "onboarding_importer" {
  key_ring_id = google_kms_key_ring.ring.id
  role        = "roles/cloudkms.importer"
  member      = local.onboarding_member
}

resource "google_secret_manager_secret" "webhook" {
  for_each = local.webhook_refs

  secret_id = each.key
  labels    = local.labels

  replication {
    auto {}
  }
}

resource "google_secret_manager_secret_iam_member" "binding" {
  for_each = local.secret_bindings

  secret_id = google_secret_manager_secret.webhook[each.value.secret].id
  role      = each.value.role
  member    = each.value.member
}

resource "google_storage_bucket_iam_member" "config_reader" {
  for_each = { exchange = local.exchange_member, onboarding = local.onboarding_member }

  bucket = google_storage_bucket.config.name
  role   = "roles/storage.objectViewer"
  member = each.value
}

resource "google_project_iam_member" "datastore_user" {
  for_each = { exchange = local.exchange_member, onboarding = local.onboarding_member }

  project = var.project_id
  role    = "roles/datastore.user"
  member  = each.value
}

resource "google_project_iam_member" "log_writer" {
  for_each = { exchange = local.exchange_member, onboarding = local.onboarding_member }

  project = var.project_id
  role    = "roles/logging.logWriter"
  member  = each.value
}
