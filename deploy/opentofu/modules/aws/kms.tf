locals {
  # Administration without use. Without a kms:* statement for the account root, IAM policies cannot
  # grant use of the key either.
  # Concrete actions only: kms:Create* would include CreateGrant, which lets any principal granted it
  # hand out Sign. No Sign, no import actions, no CreateGrant.
  # Import belongs to the on-demand agent role alone; the broker roles sign and describe (SPEC 10).
  key_admin_actions = [
    "kms:CreateAlias", "kms:DescribeKey", "kms:EnableKey", "kms:ListAliases", "kms:ListGrants",
    "kms:ListKeyPolicies", "kms:ListResourceTags", "kms:PutKeyPolicy", "kms:UpdateAlias",
    "kms:UpdateKeyDescription", "kms:RevokeGrant", "kms:DisableKey", "kms:GetKeyPolicy",
    "kms:GetKeyRotationStatus", "kms:GetPublicKey", "kms:DeleteAlias", "kms:DeleteImportedKeyMaterial",
    "kms:TagResource", "kms:UntagResource", "kms:ScheduleKeyDeletion", "kms:CancelKeyDeletion",
  ]

  key_policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat([
      {
        Sid       = "KeyAdministration"
        Effect    = "Allow"
        Principal = { AWS = "arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}:root" }
        Action    = local.key_admin_actions
        Resource  = "*"
      },
      {
        Sid       = "ExchangeSign"
        Effect    = "Allow"
        Principal = { AWS = aws_iam_role.exchange.arn }
        Action    = ["kms:Sign", "kms:DescribeKey"]
        Resource  = "*"
      },
      {
        Sid       = "OnboardingSign"
        Effect    = "Allow"
        Principal = { AWS = aws_iam_role.onboarding.arn }
        Action    = ["kms:Sign", "kms:DescribeKey"]
        Resource  = "*"
      },
      ],
      var.onboarding_agent ? [{
        Sid       = "AgentImport"
        Effect    = "Allow"
        Principal = { AWS = aws_iam_role.agent[0].arn }
        Action    = ["kms:GetParametersForImport", "kms:ImportKeyMaterial", "kms:DescribeKey"]
        Resource  = "*"
      }] : [],
    )
  })
}

# The provider models origin EXTERNAL as its own resource type; without key_material_base64 the key
# stays PendingImport until onboarding imports the App key.
resource "aws_kms_external_key" "key" {
  for_each = toset(local.key_refs)

  description             = "identity-broker App key ${each.key}"
  key_usage               = "SIGN_VERIFY"
  key_spec                = "RSA_2048"
  deletion_window_in_days = 30
  policy                  = local.key_policy
  tags                    = local.tags
}

resource "aws_kms_alias" "key" {
  for_each = aws_kms_external_key.key

  name          = "alias/${each.key}"
  target_key_id = each.value.id
}
