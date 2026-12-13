resource "google_storage_bucket" "audit" {
  name                        = "${var.name_prefix}-audit-${var.project_id}"
  location                    = var.region
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  labels                      = local.labels

  retention_policy {
    retention_period = var.audit_retention_days * 86400
    is_locked        = var.audit_retention_locked
  }
}

resource "google_logging_project_sink" "audit" {
  name                   = "${var.name_prefix}-audit"
  destination            = "storage.googleapis.com/${google_storage_bucket.audit.name}"
  unique_writer_identity = true
  filter                 = "resource.type=\"cloud_run_revision\" OR protoPayload.serviceName=\"cloudkms.googleapis.com\""
}

resource "google_storage_bucket_iam_member" "audit_writer" {
  bucket = google_storage_bucket.audit.name
  role   = "roles/storage.objectCreator"
  member = google_logging_project_sink.audit.writer_identity
}

resource "google_logging_metric" "key_import" {
  name   = "${var.name_prefix}-key-import"
  filter = "protoPayload.serviceName=\"cloudkms.googleapis.com\" AND protoPayload.methodName=(\"google.cloud.kms.v1.KeyManagementService.CreateImportJob\" OR \"google.cloud.kms.v1.KeyManagementService.ImportCryptoKeyVersion\")"

  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
  }
}

resource "google_monitoring_alert_policy" "key_import" {
  display_name          = "${var.name_prefix} key import"
  combiner              = "OR"
  notification_channels = var.alert_notification_channels
  user_labels           = local.labels

  conditions {
    display_name = "KMS import job or key import"

    condition_threshold {
      filter          = "metric.type=\"logging.googleapis.com/user/${google_logging_metric.key_import.name}\" AND resource.type=\"global\""
      comparison      = "COMPARISON_GT"
      threshold_value = 0
      duration        = "0s"

      aggregations {
        alignment_period   = "300s"
        per_series_aligner = "ALIGN_SUM"
      }
    }
  }
}
