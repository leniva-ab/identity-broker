resource "google_firestore_database" "default" {
  name        = "(default)"
  location_id = var.region
  type        = "FIRESTORE_NATIVE"
}

resource "google_storage_bucket" "config" {
  name                        = "${var.name_prefix}-config-${var.project_id}"
  location                    = var.region
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  labels                      = local.labels
}

resource "google_storage_bucket_object" "config" {
  bucket  = google_storage_bucket.config.name
  name    = "config.yaml"
  content = var.config_yaml
}

resource "google_storage_bucket_object" "bundle" {
  for_each = var.bundles

  bucket = google_storage_bucket.config.name
  name   = each.key
  source = each.value
}

resource "google_artifact_registry_repository" "ghcr" {
  repository_id = "${var.name_prefix}-ghcr"
  location      = var.region
  format        = "DOCKER"
  mode          = "REMOTE_REPOSITORY"
  labels        = local.labels

  remote_repository_config {
    docker_repository {
      custom_repository {
        uri = "https://ghcr.io"
      }
    }
  }
}

locals {
  image = "${var.region}-docker.pkg.dev/${var.project_id}/${google_artifact_registry_repository.ghcr.repository_id}/${var.image_path}@${var.image_digest}"

  services = {
    exchange   = google_service_account.exchange.email
    onboarding = google_service_account.onboarding.email
  }
}

resource "google_cloud_run_v2_service" "service" {
  for_each = local.services

  name                = "${var.name_prefix}-${each.key}"
  location            = var.region
  ingress             = "INGRESS_TRAFFIC_ALL"
  deletion_protection = var.deletion_protection
  labels              = local.labels

  template {
    service_account       = each.value
    execution_environment = "EXECUTION_ENVIRONMENT_GEN2"
    labels                = local.labels

    scaling {
      min_instance_count = 0
      max_instance_count = var.max_instance_count
    }

    containers {
      image = local.image

      env {
        name  = "IBROKER_MODE"
        value = each.key
      }
      env {
        name  = "IBROKER_CONFIG"
        value = "/etc/ibroker/config.yaml"
      }

      volume_mounts {
        name       = "config"
        mount_path = "/etc/ibroker"
      }
    }

    volumes {
      name = "config"
      gcs {
        bucket    = google_storage_bucket.config.name
        read_only = true
      }
    }
  }

  depends_on = [google_firestore_database.default, google_storage_bucket_object.config]
}

# The broker authenticates every request itself (GitHub OIDC, webhook signatures, onboarding state).
resource "google_cloud_run_v2_service_iam_member" "public" {
  for_each = google_cloud_run_v2_service.service

  name     = each.value.name
  location = each.value.location
  role     = "roles/run.invoker"
  member   = "allUsers"
}
