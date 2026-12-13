mock_provider "aws" {
  mock_resource "aws_iam_role" {
    defaults = { arn = "arn:aws:iam::000000000000:role/mock" }
  }
  mock_resource "aws_lambda_layer_version" {
    defaults = { arn = "arn:aws:lambda:eu-north-1:000000000000:layer:mock:1" }
  }
  mock_resource "aws_lambda_function" {
    defaults = {
      arn        = "arn:aws:lambda:eu-north-1:000000000000:function:mock"
      invoke_arn = "arn:aws:apigateway:eu-north-1:lambda:path/2015-03-31/functions/arn:aws:lambda:eu-north-1:000000000000:function:mock/invocations"
    }
  }
  mock_resource "aws_dynamodb_table" {
    defaults = { arn = "arn:aws:dynamodb:eu-north-1:000000000000:table/mock" }
  }
  mock_resource "aws_cloudwatch_log_group" {
    defaults = { arn = "arn:aws:logs:eu-north-1:000000000000:log-group:mock" }
  }
  mock_resource "aws_secretsmanager_secret" {
    defaults = { arn = "arn:aws:secretsmanager:eu-north-1:000000000000:secret:mock" }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
  mock_resource "aws_apigatewayv2_api" {
    defaults = { execution_arn = "arn:aws:execute-api:eu-north-1:000000000000:mock" }
  }
  mock_resource "aws_s3_bucket" {
    defaults = { arn = "arn:aws:s3:::mock" }
  }
}
mock_provider "archive" {}
mock_provider "local" {}

variables {
  ibroker_version = "v0.0.0-test"
  config_yaml     = "cloud: aws\n"
  bundles         = {}
  lambda_zip      = "tests/fixtures/bootstrap.zip"
  owners = [{
    owner_id = 152985083
    login    = "leniva-ab"
    roles = [
      { role = "release", events = [] },
      { role = "deps-approve", events = ["pull_request"] },
    ]
  }]
}

run "key_names" {
  command = plan

  assert {
    condition = join(",", output.key_refs) == join(",", [
      "152985083-deps-approve",
      "152985083-deps-approve-next",
      "152985083-release",
      "152985083-release-next",
    ])
    error_message = "key refs must be <owner_id>-<role> and <owner_id>-<role>-next for every role"
  }

  assert {
    condition     = alltrue([for k, v in aws_kms_alias.key : v.name == "alias/${k}"])
    error_message = "each key needs the alias alias/<key_ref>"
  }

  assert {
    condition = alltrue([for k, v in aws_kms_external_key.key :
      v.key_usage == "SIGN_VERIFY" && v.key_spec == "RSA_2048"
    ])
    error_message = "keys must be external-origin RSA_2048 sign keys"
  }
}

run "disabled_role_has_no_key" {
  command = plan

  variables {
    disabled_roles = ["release"]
  }

  assert {
    condition     = join(",", output.key_refs) == "152985083-deps-approve,152985083-deps-approve-next"
    error_message = "a disabled role must get no key"
  }
}

run "webhook_secrets_only_for_webhook_roles" {
  command = plan

  assert {
    condition = toset(keys(aws_secretsmanager_secret.webhook)) == toset([
      "152985083-deps-approve-webhook",
      "152985083-deps-approve-next-webhook",
    ])
    error_message = "only roles with events get webhook secrets, one per slot"
  }

  assert {
    condition     = alltrue([for k, v in aws_secretsmanager_secret.webhook : v.name == k])
    error_message = "the secret name is the <key_ref>-webhook map key"
  }
}

# apply against the mock provider: plan leaves the policy documents unknown
run "exchange_cannot_import" {
  command = apply


  # positive twin: the statement exists, so the negative checks below cannot pass vacuously
  assert {
    condition = length([for s in jsondecode(aws_iam_role_policy.exchange_kms[0].policy).Statement :
      s if contains(s.Action, "kms:Sign") && contains(s.Action, "kms:DescribeKey")
    ]) == 1
    error_message = "exchange must be allowed kms:Sign and kms:DescribeKey"
  }

  assert {
    condition     = toset(flatten([for s in jsondecode(aws_iam_role_policy.exchange_kms[0].policy).Statement : s.Resource])) == toset([for k in aws_kms_external_key.key : k.arn])
    error_message = "exchange KMS access must be on exactly the key ARNs"
  }

  assert {
    condition = length([for s in jsondecode(aws_iam_role_policy.exchange_kms[0].policy).Statement :
      s if length(setintersection(s.Action, ["kms:ImportKeyMaterial", "kms:GetParametersForImport", "kms:*", "*"])) > 0
    ]) == 0
    error_message = "exchange must not be able to import key material"
  }

  assert {
    condition = alltrue([for p in [
      aws_iam_role_policy.exchange_data[0].policy,
      aws_iam_role_policy.exchange_secrets[0].policy,
      ] : !strcontains(p, "kms:ImportKeyMaterial") && !strcontains(p, "kms:GetParametersForImport")
    ])
    error_message = "no other exchange policy may grant import"
  }
}

# apply against the mock provider: plan leaves the policy documents unknown
run "onboarding_cannot_sign" {
  command = apply


  assert {
    condition = length([for s in jsondecode(aws_iam_role_policy.onboarding_kms[0].policy).Statement :
      s if length(setsubtract(["kms:GetParametersForImport", "kms:ImportKeyMaterial", "kms:DescribeKey"], s.Action)) == 0
    ]) == 1
    error_message = "onboarding must be allowed to import and describe"
  }

  assert {
    condition     = toset(flatten([for s in jsondecode(aws_iam_role_policy.onboarding_kms[0].policy).Statement : s.Resource])) == toset([for k in aws_kms_external_key.key : k.arn])
    error_message = "onboarding KMS access must be on exactly the key ARNs"
  }

  assert {
    condition = length([for s in jsondecode(aws_iam_role_policy.onboarding_kms[0].policy).Statement :
      s if length(setintersection(s.Action, ["kms:Sign", "kms:*", "*"])) > 0
    ]) == 0
    error_message = "onboarding must not be able to sign"
  }

  assert {
    condition = alltrue([for p in [
      aws_iam_role_policy.onboarding_data[0].policy,
      aws_iam_role_policy.onboarding_secrets[0].policy,
      ] : !strcontains(p, "kms:Sign")
    ])
    error_message = "no other onboarding policy may grant signing"
  }
}

run "aws_compute_off" {
  command = plan

  variables {
    compute_enabled = false
  }

  assert {
    condition     = length(aws_lambda_function.exchange) + length(aws_lambda_function.onboarding) == 0
    error_message = "no Lambda when compute is disabled"
  }

  assert {
    condition     = length(aws_kms_external_key.key) == 4 && aws_dynamodb_table.state.billing_mode == "PAY_PER_REQUEST"
    error_message = "the data plane must still plan with compute disabled"
  }

  assert {
    condition     = output.exchange_url == null && output.exchange_identity == null
    error_message = "compute outputs are null when disabled"
  }
}

run "aws_compute_on" {
  command = plan

  assert {
    condition     = aws_lambda_function.exchange[0].runtime == "provided.al2023" && aws_lambda_function.onboarding[0].runtime == "provided.al2023"
    error_message = "both functions run on provided.al2023"
  }

  assert {
    condition     = alltrue([for f in [aws_lambda_function.exchange[0], aws_lambda_function.onboarding[0]] : f.architectures == tolist(["arm64"])])
    error_message = "both functions run on arm64"
  }

  assert {
    condition     = aws_iam_role.exchange[0].name != aws_iam_role.onboarding[0].name
    error_message = "the two functions need separate roles"
  }

  assert {
    condition     = aws_lambda_function.exchange[0].environment[0].variables["IBROKER_MODE"] == "exchange" && aws_lambda_function.onboarding[0].environment[0].variables["IBROKER_MODE"] == "onboarding"
    error_message = "IBROKER_MODE must be set per function"
  }

  assert {
    condition     = aws_apigatewayv2_stage.default[0].default_route_settings[0].throttling_rate_limit > 0
    error_message = "the HTTP API must throttle"
  }
}

run "compute_requires_lambda_zip" {
  command = plan

  variables {
    lambda_zip = null
  }

  expect_failures = [aws_lambda_function.exchange, aws_lambda_function.onboarding]
}
