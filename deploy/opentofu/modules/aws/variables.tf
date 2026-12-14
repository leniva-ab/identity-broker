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
  description = "Broker release; tagged on every resource that takes tags."
  type        = string
}

variable "config_yaml" {
  description = "Content of the broker config.yaml, shipped in the config layer."
  type        = string
}

variable "bundles" {
  description = "Policy bundles to ship in the config layer: file name to local path."
  type        = map(string)
  default     = {}
}

variable "disabled_roles" {
  description = "Role names that get no key and no secrets."
  type        = list(string)
  default     = []
}

variable "compute_enabled" {
  description = "Plans the Lambdas, API Gateway and their IAM. Off for the emulator, which has neither."
  type        = bool
  default     = true
}

variable "lambda_zip" {
  description = "Zip holding the broker as `bootstrap` (provided.al2023, arm64). Required when compute_enabled."
  type        = string
  default     = null
}

variable "throttle_rate_limit" {
  description = "Steady requests per second for the whole HTTP API."
  type        = number
  default     = 10
}

variable "throttle_burst_limit" {
  description = "Burst requests for the whole HTTP API."
  type        = number
  default     = 20
}

variable "log_retention_days" {
  description = "Retention of the audit log group."
  type        = number
  default     = 365
}

variable "audit_object_lock_mode" {
  description = "Object Lock mode of the audit export bucket: GOVERNANCE in dev, COMPLIANCE once the retention is final."
  type        = string
  default     = "GOVERNANCE"

  validation {
    condition     = contains(["GOVERNANCE", "COMPLIANCE"], var.audit_object_lock_mode)
    error_message = "audit_object_lock_mode must be GOVERNANCE or COMPLIANCE."
  }
}

variable "audit_retention_days" {
  description = "Default Object Lock retention of exported audit logs."
  type        = number
  default     = 365
}

variable "onboarding_agent" {
  description = "Creates the on-demand onboarding agent and its import-only role; apply true for an onboarding or rotation, then false. Independent of compute_enabled: a SaaS owner runs keys and the agent without broker compute."
  type        = bool
  default     = false
}

variable "agent_config_yaml" {
  description = "Content of the agent's config.yaml (owner_id, broker_url, aws.region, agent.aws_account). Required when onboarding_agent is true."
  type        = string
  default     = ""
}
