resource "google_service_account" "exchange" {
  account_id   = "${var.name_prefix}-exchange"
  display_name = "identity-broker exchange"
}

resource "google_service_account" "onboarding" {
  account_id   = "${var.name_prefix}-onboarding"
  display_name = "identity-broker onboarding"
}

locals {
  # The whole policy of each key: nothing else can be added outside OpenTofu. Import belongs to the
  # on-demand agent alone (SPEC 10); exchange and onboarding sign, onboarding also describes.
  key_policy = jsonencode({
    bindings = concat(
      [
        { role = "roles/cloudkms.signerVerifier", members = [local.exchange_member, local.onboarding_member] },
        { role = "roles/cloudkms.viewer", members = [local.exchange_member, local.onboarding_member] },
      ],
      var.onboarding_agent ? [
        { role = "roles/cloudkms.importer", members = [local.agent_member] },
        { role = google_project_iam_custom_role.agent_version_create[0].id, members = [local.agent_member] },
      ] : [],
    )
  })

  secret_bindings = merge(
    merge([
      for ref in local.webhook_refs : {
        "${ref}/exchange"   = { secret = ref, member = local.exchange_member, role = "roles/secretmanager.secretAccessor" }
        "${ref}/onboarding" = { secret = ref, member = local.onboarding_member, role = "roles/secretmanager.secretAccessor" }
      }
    ]...),
    var.onboarding_agent ? merge([
      for ref in local.webhook_refs : {
        "${ref}/agent" = { secret = ref, member = local.agent_member, role = "roles/secretmanager.secretVersionAdder" }
      }
    ]...) : {},
  )
}

resource "google_kms_crypto_key_iam_policy" "policy" {
  for_each = google_kms_crypto_key.key

  crypto_key_id = each.value.id
  policy_data   = local.key_policy
}

# CreateImportJob has the key ring as its parent, so a per-key binding cannot authorize it
# (SPEC 10 fallback). Only the agent holds it, and only while it exists; the import alert in
# audit.tf covers the wider scope.
resource "google_kms_key_ring_iam_member" "agent_importer" {
  count = var.onboarding_agent ? 1 : 0

  key_ring_id = google_kms_key_ring.ring.id
  role        = "roles/cloudkms.importer"
  member      = local.agent_member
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
