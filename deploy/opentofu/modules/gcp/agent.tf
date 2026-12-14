# The on-demand onboarding agent (SPEC 10): the only identity that imports keys or adds secret
# versions. Its key and secret bindings live in iam.tf next to the policies they belong to.
resource "google_service_account" "agent" {
  count = var.onboarding_agent ? 1 : 0

  account_id   = "${var.name_prefix}-agent"
  display_name = "identity-broker onboarding agent"
}

# ImportCryptoKeyVersion needs cryptoKeyVersions.create on the key, and the import checks the slot is
# empty and waits for the new version (list, get); roles/cloudkms.importer has none of these.
resource "google_project_iam_custom_role" "agent_version_create" {
  count = var.onboarding_agent ? 1 : 0

  role_id     = replace("${var.name_prefix}_agent_version_create", "-", "_")
  title       = "identity-broker agent key version create"
  permissions = ["cloudkms.cryptoKeyVersions.create", "cloudkms.cryptoKeyVersions.get", "cloudkms.cryptoKeyVersions.list"]
}

# The agent's config is not the broker's, so it gets its own bucket instead of read access to config.
resource "google_storage_bucket" "agent_config" {
  count = var.onboarding_agent ? 1 : 0

  name                        = "${var.name_prefix}-agent-config-${var.project_id}"
  location                    = var.region
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  force_destroy               = true
  labels                      = local.labels
}

resource "google_storage_bucket_object" "agent_config" {
  count = var.onboarding_agent ? 1 : 0

  bucket  = google_storage_bucket.agent_config[0].name
  name    = "config.yaml"
  content = var.agent_config_yaml
}

resource "google_storage_bucket_iam_member" "agent_config_reader" {
  count = var.onboarding_agent ? 1 : 0

  bucket = google_storage_bucket.agent_config[0].name
  role   = "roles/storage.objectViewer"
  member = local.agent_member
}

resource "google_cloud_run_v2_service" "agent" {
  count = var.onboarding_agent ? 1 : 0

  name                = "${var.name_prefix}-agent"
  location            = var.region
  ingress             = lookup({ all = "INGRESS_TRAFFIC_ALL", internal-and-cloud-load-balancing = "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER", internal = "INGRESS_TRAFFIC_INTERNAL_ONLY" }, var.agent_ingress)
  deletion_protection = false
  labels              = local.labels

  template {
    service_account       = google_service_account.agent[0].email
    execution_environment = "EXECUTION_ENVIRONMENT_GEN2"
    labels                = local.labels

    scaling {
      min_instance_count = 0
      max_instance_count = 1
    }

    containers {
      image = local.image

      env {
        name  = "IBROKER_MODE"
        value = "onboarding-agent"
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
        bucket    = google_storage_bucket.agent_config[0].name
        read_only = true
      }
    }
  }

  depends_on = [google_storage_bucket_object.agent_config, google_storage_bucket_iam_member.agent_config_reader]

  lifecycle {
    precondition {
      condition     = var.agent_config_yaml != ""
      error_message = "agent_config_yaml is required when onboarding_agent is true."
    }
  }
}

# Public by default: the admin's browser calls the agent, and the flow is authenticated by the
# onboarding state and the broker's claim check against the agent's cloud identity.
resource "google_cloud_run_v2_service_iam_member" "agent_public" {
  count = var.onboarding_agent ? 1 : 0

  name     = google_cloud_run_v2_service.agent[0].name
  location = google_cloud_run_v2_service.agent[0].location
  role     = "roles/run.invoker"
  member   = "allUsers"
}
