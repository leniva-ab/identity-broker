variable "project_id" {
  description = "GCP project that holds every resource."
  type        = string
}

variable "region" {
  description = "Region for Cloud Run, Firestore, KMS and the buckets."
  type        = string
  default     = "europe-north1"
}

variable "owners" {
  description = "Owners and their roles; roles is jsondecode(file(\"roles.json\")).roles from the policy bundle."
  type = list(object({
    owner_id = number
    login    = string
    roles = list(object({
      role   = string
      events = list(string)
    }))
  }))

  validation {
    condition     = alltrue([for o in var.owners : o.owner_id > 0 && alltrue([for r in o.roles : can(regex("^[a-z0-9]+(-[a-z0-9]+)*$", r.role))])])
    error_message = "owner_id must be positive and role names must be lowercase kebab-case."
  }
}

variable "name_prefix" {
  description = "Prefix of every named resource."
  type        = string
  default     = "ibroker"
}

variable "ibroker_version" {
  description = "Broker release; labelled on every resource that takes labels (label values allow no dots, so dots become underscores)."
  type        = string
}

variable "config_yaml" {
  description = "Content of the broker config.yaml, mounted read-only at /etc/ibroker."
  type        = string
}

variable "bundles" {
  description = "Policy bundles to mount next to the config: file name to local path."
  type        = map(string)
  default     = {}
}

variable "disabled_roles" {
  description = "Role names that get no key and no secrets."
  type        = list(string)
  default     = []
}

variable "image_digest" {
  description = "Digest (sha256:...) of the broker image in ghcr.io/leniva-ab/ibroker. Required: it exists only after a release."
  type        = string

  validation {
    condition     = can(regex("^sha256:[0-9a-f]{64}$", var.image_digest))
    error_message = "image_digest must look like sha256:<64 hex>."
  }
}

variable "image_path" {
  description = "Image path on the ghcr.io proxy repository."
  type        = string
  default     = "leniva-ab/ibroker"
}

variable "max_instance_count" {
  description = "Instance cap per Cloud Run service."
  type        = number
  default     = 2
}

variable "deletion_protection" {
  description = "Cloud Run deletion protection; off in dev."
  type        = bool
  default     = false
}

variable "audit_retention_days" {
  description = "Retention of the audit log bucket."
  type        = number
  default     = 365
}

variable "audit_retention_locked" {
  description = "Locks the audit bucket retention policy. Irreversible: false in dev."
  type        = bool
  default     = false
}

variable "alert_notification_channels" {
  description = "Monitoring notification channels for the key-import alert."
  type        = list(string)
  default     = []
}

variable "onboarding_agent" {
  description = "Creates the on-demand onboarding agent and its import-only identity; apply true for an onboarding or rotation, then false."
  type        = bool
  default     = false
}

variable "agent_config_yaml" {
  description = "Content of the agent's config.yaml (owner_id, broker_url, gcp.project, gcp.key_ring). Required when onboarding_agent is true."
  type        = string
  default     = ""
}

variable "agent_ingress" {
  description = "Ingress of the agent service: all, internal-and-cloud-load-balancing or internal. The admin's browser must reach it, so internal needs a load balancer or VPN."
  type        = string
  default     = "all"

  validation {
    condition     = contains(["all", "internal-and-cloud-load-balancing", "internal"], var.agent_ingress)
    error_message = "agent_ingress must be all, internal-and-cloud-load-balancing or internal."
  }
}
