data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}
data "aws_region" "current" {}

locals {
  tags = {
    ibroker_version = var.ibroker_version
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
  key_arns     = [for k in local.key_refs : aws_kms_external_key.key[k].arn]

  compute = var.compute_enabled ? 1 : 0
}
