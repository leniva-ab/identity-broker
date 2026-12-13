resource "google_kms_key_ring" "ring" {
  name     = var.name_prefix
  location = var.region
}

# import_only keys start without a version: onboarding imports the GitHub App key into them.
# The import job itself is created by the broker at run time, so none is declared here.
resource "google_kms_crypto_key" "key" {
  for_each = toset(local.key_refs)

  name                          = each.key
  key_ring                      = google_kms_key_ring.ring.id
  purpose                       = "ASYMMETRIC_SIGN"
  import_only                   = true
  skip_initial_version_creation = true
  labels                        = local.labels

  version_template {
    algorithm        = "RSA_SIGN_PKCS1_2048_SHA256"
    protection_level = "SOFTWARE"
  }
}
