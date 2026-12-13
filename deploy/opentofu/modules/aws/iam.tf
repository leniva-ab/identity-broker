locals {
  lambda_assume = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { Service = "lambda.amazonaws.com" }
    }]
  })
}

resource "aws_iam_role" "exchange" {
  count = local.compute

  name               = "${var.name_prefix}-exchange"
  assume_role_policy = local.lambda_assume
  tags               = local.tags
}

resource "aws_iam_role" "onboarding" {
  count = local.compute

  name               = "${var.name_prefix}-onboarding"
  assume_role_policy = local.lambda_assume
  tags               = local.tags
}

resource "aws_iam_role_policy_attachment" "basic_execution" {
  for_each = var.compute_enabled ? { exchange = aws_iam_role.exchange[0].name, onboarding = aws_iam_role.onboarding[0].name } : {}

  role       = each.value
  policy_arn = "arn:${data.aws_partition.current.partition}:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

# Exchange can sign and read webhook secrets; it can never import key material.
resource "aws_iam_role_policy" "exchange_kms" {
  count = local.compute

  name = "kms-sign"
  role = aws_iam_role.exchange[0].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["kms:Sign", "kms:DescribeKey"]
      Resource = local.key_arns
    }]
  })
}

resource "aws_iam_role_policy" "exchange_secrets" {
  count = local.secrets_policy

  name = "webhook-secrets-read"
  role = aws_iam_role.exchange[0].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["secretsmanager:GetSecretValue"]
      Resource = [for s in aws_secretsmanager_secret.webhook : s.arn]
    }]
  })
}

resource "aws_iam_role_policy" "exchange_data" {
  count = local.compute

  name   = "state-and-audit"
  role   = aws_iam_role.exchange[0].id
  policy = local.data_policy
}

# Onboarding can import and describe keys and write webhook secrets; it can never sign.
resource "aws_iam_role_policy" "onboarding_kms" {
  count = local.compute

  name = "kms-import"
  role = aws_iam_role.onboarding[0].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["kms:GetParametersForImport", "kms:ImportKeyMaterial", "kms:DescribeKey"]
      Resource = local.key_arns
    }]
  })
}

resource "aws_iam_role_policy" "onboarding_secrets" {
  count = local.secrets_policy

  name = "webhook-secrets-write"
  role = aws_iam_role.onboarding[0].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["secretsmanager:PutSecretValue", "secretsmanager:DescribeSecret"]
      Resource = [for s in aws_secretsmanager_secret.webhook : s.arn]
    }]
  })
}

resource "aws_iam_role_policy" "onboarding_data" {
  count = local.compute

  name   = "state-and-audit"
  role   = aws_iam_role.onboarding[0].id
  policy = local.data_policy
}

locals {
  secrets_policy = var.compute_enabled && length(local.webhook_refs) > 0 ? 1 : 0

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
