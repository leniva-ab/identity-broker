locals {
  labels = {
    ibroker_version = replace(var.ibroker_version, "/[^a-z0-9_-]/", "_")
    managed_by      = "opentofu"
  }

  active_roles = flatten([
    for o in var.owners : [
      for r in o.roles : {
        owner_id = o.owner_id
        role     = r.role
        webhook  = length(r.events) > 0
      } if !contains(var.disabled_roles, r.role)
    ]
  ])

  # Two slots per (owner, role); rotation alternates between them (SPEC 7.1).
  slots = flatten([
    for r in local.active_roles : [
      for suffix in ["", "-next"] : {
        ref     = "${r.owner_id}-${r.role}${suffix}"
        webhook = r.webhook
      }
    ]
  ])

  key_refs     = sort([for s in local.slots : s.ref])
  webhook_refs = toset([for s in local.slots : "${s.ref}-webhook" if s.webhook])

  exchange_member   = "serviceAccount:${google_service_account.exchange.email}"
  onboarding_member = "serviceAccount:${google_service_account.onboarding.email}"
  agent_member      = var.onboarding_agent ? "serviceAccount:${google_service_account.agent[0].email}" : ""
}
