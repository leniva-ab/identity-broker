locals {
  lambda_assume = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { Service = "lambda.amazonaws.com" }
    }]
  })

  secrets_policy = length(local.webhook_refs) > 0 ? 1 : 0
  webhook_arns   = [for s in aws_secretsmanager_secret.webhook : s.arn]

  data_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:DeleteItem", "dynamodb:Query"]
        Resource = [aws_dynamodb_table.state.arn]
      },
      {
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"]
        Resource = ["${aws_cloudwatch_log_group.audit.arn}:*"]
      },
    ]
  })
}

# The roles always exist because every key policy names them. KMS permissions live only in the key
# policies (kms.tf); the policies below carry everything else.
resource "aws_iam_role" "exchange" {
  name               = "${var.name_prefix}-exchange"
  assume_role_policy = local.lambda_assume
  tags               = local.tags
}

resource "aws_iam_role" "onboarding" {
  name               = "${var.name_prefix}-onboarding"
  assume_role_policy = local.lambda_assume
  tags               = local.tags
}

resource "aws_iam_role_policy" "exchange_secrets" {
  count = local.secrets_policy

  name = "webhook-secrets-read"
  role = aws_iam_role.exchange.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["secretsmanager:GetSecretValue"]
      Resource = local.webhook_arns
    }]
  })
}

resource "aws_iam_role_policy" "exchange_data" {
  name   = "state-and-audit"
  role   = aws_iam_role.exchange.id
  policy = local.data_policy
}

# Webhook secrets are pre-created here, so the broker's CreateSecret fallback is never needed.
resource "aws_iam_role_policy" "onboarding_secrets" {
  count = local.secrets_policy

  name = "webhook-secrets-write"
  role = aws_iam_role.onboarding.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["secretsmanager:PutSecretValue"]
      Resource = local.webhook_arns
    }]
  })
}

resource "aws_iam_role_policy" "onboarding_data" {
  name   = "state-and-audit"
  role   = aws_iam_role.onboarding.id
  policy = local.data_policy
}

resource "aws_cloudwatch_log_group" "function" {
  for_each = var.compute_enabled ? toset(["exchange", "onboarding"]) : toset([])

  name              = "/aws/lambda/${var.name_prefix}-${each.key}"
  retention_in_days = var.log_retention_days
  tags              = local.tags
}

resource "aws_iam_role_policy" "function_logs" {
  for_each = aws_cloudwatch_log_group.function

  name = "function-logs"
  role = each.key == "exchange" ? aws_iam_role.exchange.id : aws_iam_role.onboarding.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
      Resource = ["${each.value.arn}:*"]
    }]
  })
}
