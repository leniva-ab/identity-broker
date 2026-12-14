output "exchange_url" {
  description = "URL of the exchange Cloud Run service."
  value       = google_cloud_run_v2_service.service["exchange"].uri
}

output "onboarding_url" {
  description = "URL of the onboarding Cloud Run service."
  value       = google_cloud_run_v2_service.service["onboarding"].uri
}

output "key_refs" {
  description = "Every key ref, two slots per (owner, role)."
  value       = local.key_refs
}

output "exchange_identity" {
  description = "Email of the exchange service account."
  value       = google_service_account.exchange.email
}

output "onboarding_identity" {
  description = "Email of the onboarding service account."
  value       = google_service_account.onboarding.email
}

output "key_ring" {
  description = "Full key ring path for the gcp.key_ring config key."
  value       = google_kms_key_ring.ring.id
}

output "agent_url" {
  description = "URL of the onboarding agent for owner.yaml onboarding_agent; null while onboarding_agent is false."
  value       = var.onboarding_agent ? google_cloud_run_v2_service.agent[0].uri : null
}

output "agent_identity" {
  description = "Email of the agent service account for owner.yaml onboarding_agent; null while onboarding_agent is false."
  value       = var.onboarding_agent ? google_service_account.agent[0].email : null
}
