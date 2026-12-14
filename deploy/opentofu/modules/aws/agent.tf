# The on-demand onboarding agent (SPEC 10): the only identity that imports key material or writes
# webhook secrets. Its KMS permission is the AgentImport statement in each key policy (kms.tf).
locals {
  agent_compute = var.onboarding_agent && var.compute_enabled ? 1 : 0
}

resource "aws_iam_role" "agent" {
  count = var.onboarding_agent ? 1 : 0

  name               = "${var.name_prefix}-agent"
  assume_role_policy = local.lambda_assume
  tags               = local.tags
}

resource "aws_iam_role_policy" "agent_secrets" {
  count = var.onboarding_agent && local.secrets_policy == 1 ? 1 : 0

  name = "webhook-secrets-write"
  role = aws_iam_role.agent[0].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["secretsmanager:PutSecretValue"]
      Resource = local.webhook_arns
    }]
  })
}

resource "aws_cloudwatch_log_group" "agent" {
  count = local.agent_compute

  name              = "/aws/lambda/${var.name_prefix}-agent"
  retention_in_days = var.log_retention_days
  tags              = local.tags
}

resource "aws_iam_role_policy" "agent_logs" {
  count = local.agent_compute

  name = "function-logs"
  role = aws_iam_role.agent[0].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
      Resource = ["${aws_cloudwatch_log_group.agent[0].arn}:*"]
    }]
  })
}

# The agent's config is not the broker's, so it ships in its own layer.
resource "local_file" "agent_layer_config" {
  count = local.agent_compute

  filename        = "${path.root}/.ibroker-agent-layer/ibroker/config.yaml"
  content         = var.agent_config_yaml
  file_permission = "0644"
}

data "archive_file" "agent_layer" {
  count = local.agent_compute

  type        = "zip"
  source_dir  = "${path.root}/.ibroker-agent-layer"
  output_path = "${path.root}/.ibroker-agent-layer.zip"

  depends_on = [local_file.agent_layer_config]
}

resource "aws_lambda_layer_version" "agent_config" {
  count = local.agent_compute

  layer_name               = "${var.name_prefix}-agent-config"
  filename                 = data.archive_file.agent_layer[0].output_path
  source_code_hash         = data.archive_file.agent_layer[0].output_base64sha256
  compatible_architectures = ["arm64"]
  compatible_runtimes      = ["provided.al2023"]
}

resource "aws_lambda_function" "agent" {
  count = local.agent_compute

  function_name    = "${var.name_prefix}-agent"
  role             = aws_iam_role.agent[0].arn
  runtime          = "provided.al2023"
  architectures    = ["arm64"]
  handler          = "bootstrap"
  filename         = var.lambda_zip
  source_code_hash = var.lambda_zip == null ? null : filebase64sha256(var.lambda_zip)
  layers           = [aws_lambda_layer_version.agent_config[0].arn]
  timeout          = 30
  tags             = local.tags

  environment {
    variables = {
      IBROKER_MODE   = "onboarding-agent"
      IBROKER_CONFIG = "/opt/ibroker/config.yaml"
    }
  }

  depends_on = [aws_cloudwatch_log_group.agent]

  lifecycle {
    precondition {
      condition     = var.lambda_zip != null && var.agent_config_yaml != ""
      error_message = "lambda_zip and agent_config_yaml are required when onboarding_agent and compute_enabled are true."
    }
  }
}

# Auth NONE: the admin's browser calls the agent directly, and the flow is authenticated by the
# onboarding state and the broker's claim check against the agent's role ARN.
resource "aws_lambda_function_url" "agent" {
  count = local.agent_compute

  function_name      = aws_lambda_function.agent[0].function_name
  authorization_type = "NONE"
}

resource "aws_lambda_permission" "agent_url" {
  count = local.agent_compute

  action                 = "lambda:InvokeFunctionUrl"
  function_name          = aws_lambda_function.agent[0].function_name
  principal              = "*"
  function_url_auth_type = "NONE"
}
