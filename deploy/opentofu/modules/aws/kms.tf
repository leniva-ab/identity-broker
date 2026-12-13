# The provider models origin EXTERNAL as its own resource type; without key_material_base64 the key
# stays PendingImport until onboarding imports the App key.
resource "aws_kms_external_key" "key" {
  for_each = toset(local.key_refs)

  description             = "identity-broker App key ${each.key}"
  key_usage               = "SIGN_VERIFY"
  key_spec                = "RSA_2048"
  deletion_window_in_days = 30
  tags                    = local.tags
}

resource "aws_kms_alias" "key" {
  for_each = aws_kms_external_key.key

  name          = "alias/${each.key}"
  target_key_id = each.value.id
}
