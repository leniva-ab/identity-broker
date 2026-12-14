resource "local_file" "layer_config" {
  count = local.compute

  filename        = "${path.root}/.ibroker-layer/ibroker/config.yaml"
  content         = var.config_yaml
  file_permission = "0644"
}

resource "local_file" "layer_bundle" {
  for_each = var.compute_enabled ? var.bundles : {}

  filename        = "${path.root}/.ibroker-layer/ibroker/${each.key}"
  content_base64  = filebase64(each.value)
  file_permission = "0644"
}

data "archive_file" "layer" {
  count = local.compute

  type        = "zip"
  source_dir  = "${path.root}/.ibroker-layer"
  output_path = "${path.root}/.ibroker-layer.zip"

  depends_on = [local_file.layer_config, local_file.layer_bundle]
}

resource "aws_lambda_layer_version" "config" {
  count = local.compute

  layer_name               = "${var.name_prefix}-config"
  filename                 = data.archive_file.layer[0].output_path
  source_code_hash         = data.archive_file.layer[0].output_base64sha256
  compatible_architectures = ["arm64"]
  compatible_runtimes      = ["provided.al2023"]
}

resource "aws_lambda_function" "exchange" {
  count = local.compute

  function_name    = "${var.name_prefix}-exchange"
  role             = aws_iam_role.exchange.arn
  runtime          = "provided.al2023"
  architectures    = ["arm64"]
  handler          = "bootstrap"
  filename         = var.lambda_zip
  source_code_hash = var.lambda_zip == null ? null : filebase64sha256(var.lambda_zip)
  layers           = [aws_lambda_layer_version.config[0].arn]
  timeout          = 10
  tags             = local.tags

  environment {
    variables = {
      IBROKER_MODE   = "exchange"
      IBROKER_CONFIG = "/opt/ibroker/config.yaml"
    }
  }

  depends_on = [aws_cloudwatch_log_group.function]

  lifecycle {
    precondition {
      condition     = var.lambda_zip != null
      error_message = "lambda_zip is required when compute_enabled is true."
    }
  }
}

resource "aws_lambda_function" "onboarding" {
  count = local.compute

  function_name    = "${var.name_prefix}-onboarding"
  role             = aws_iam_role.onboarding.arn
  runtime          = "provided.al2023"
  architectures    = ["arm64"]
  handler          = "bootstrap"
  filename         = var.lambda_zip
  source_code_hash = var.lambda_zip == null ? null : filebase64sha256(var.lambda_zip)
  layers           = [aws_lambda_layer_version.config[0].arn]
  timeout          = 10
  tags             = local.tags

  environment {
    variables = {
      IBROKER_MODE   = "onboarding"
      IBROKER_CONFIG = "/opt/ibroker/config.yaml"
    }
  }

  depends_on = [aws_cloudwatch_log_group.function]

  lifecycle {
    precondition {
      condition     = var.lambda_zip != null
      error_message = "lambda_zip is required when compute_enabled is true."
    }
  }
}

resource "aws_apigatewayv2_api" "broker" {
  count = local.compute

  name          = var.name_prefix
  protocol_type = "HTTP"
  tags          = local.tags
}

locals {
  routes = var.compute_enabled ? {
    "POST /v1/tokens"                 = "exchange"
    "POST /v1/webhooks/github"        = "exchange"
    "GET /healthz"                    = "exchange"
    "POST /v1/apps/onboarding"        = "onboarding"
    "GET /v1/apps/onboarding/{state}" = "onboarding"
    "POST /v1/apps/onboarding/claim"  = "onboarding"
    "POST /v1/apps/onboarding/result" = "onboarding"
  } : {}
}

resource "aws_apigatewayv2_integration" "function" {
  for_each = var.compute_enabled ? { exchange = aws_lambda_function.exchange[0], onboarding = aws_lambda_function.onboarding[0] } : {}

  api_id                 = aws_apigatewayv2_api.broker[0].id
  integration_type       = "AWS_PROXY"
  integration_uri        = each.value.invoke_arn
  payload_format_version = "2.0"
}

resource "aws_apigatewayv2_route" "route" {
  for_each = local.routes

  api_id    = aws_apigatewayv2_api.broker[0].id
  route_key = each.key
  target    = "integrations/${aws_apigatewayv2_integration.function[each.value].id}"
}

resource "aws_apigatewayv2_stage" "default" {
  count = local.compute

  api_id      = aws_apigatewayv2_api.broker[0].id
  name        = "$default"
  auto_deploy = true
  tags        = local.tags

  default_route_settings {
    throttling_rate_limit  = var.throttle_rate_limit
    throttling_burst_limit = var.throttle_burst_limit
  }
}

resource "aws_lambda_permission" "api" {
  for_each = var.compute_enabled ? { exchange = aws_lambda_function.exchange[0], onboarding = aws_lambda_function.onboarding[0] } : {}

  action        = "lambda:InvokeFunction"
  function_name = each.value.function_name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "${aws_apigatewayv2_api.broker[0].execution_arn}/*/*"
}
