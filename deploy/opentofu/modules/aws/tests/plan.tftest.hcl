mock_provider "aws" {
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

# The mock provider repeats one generated value per attribute, so instances that the checks must tell
# apart get distinct ARNs.
override_resource {
  target = aws_iam_role.exchange
  values = { arn = "arn:aws:iam::000000000000:role/exchange" }
}

override_resource {
  target = aws_iam_role.onboarding
  values = { arn = "arn:aws:iam::000000000000:role/onboarding" }
}

override_resource {
  target = aws_iam_role.agent
  values = { arn = "arn:aws:iam::000000000000:role/agent" }
}

override_resource {
  target = aws_secretsmanager_secret.webhook["152985083-deps-approve-webhook"]
  values = { arn = "arn:aws:secretsmanager:eu-north-1:000000000000:secret:deps" }
}

override_resource {
  target = aws_secretsmanager_secret.webhook["152985083-deps-approve-next-webhook"]
  values = { arn = "arn:aws:secretsmanager:eu-north-1:000000000000:secret:deps-next" }
}

override_resource {
  target = aws_cloudwatch_log_group.function["exchange"]
  values = { arn = "arn:aws:logs:eu-north-1:000000000000:log-group:/aws/lambda/ibroker-exchange" }
}
override_resource {
  target = aws_cloudwatch_log_group.function["onboarding"]
  values = { arn = "arn:aws:logs:eu-north-1:000000000000:log-group:/aws/lambda/ibroker-onboarding" }
}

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
run "key_policies_name_only_the_two_roles" {
  command = apply

  assert {
    condition     = length(aws_kms_external_key.key) == 4
    error_message = "expected one key per slot"
  }

  # positive: every key's policy has exactly one exchange and one onboarding statement with the exact action sets
  assert {
    condition = alltrue([for k, v in aws_kms_external_key.key : length([
      for s in jsondecode(v.policy).Statement : s
      if s.Principal.AWS == aws_iam_role.exchange.arn && toset(s.Action) == toset(["kms:Sign", "kms:DescribeKey"])
    ]) == 1])
    error_message = "every key must allow the exchange role exactly kms:Sign and kms:DescribeKey"
  }

  assert {
    condition = alltrue([for k, v in aws_kms_external_key.key : length([
      for s in jsondecode(v.policy).Statement : s
      if s.Principal.AWS == aws_iam_role.onboarding.arn && toset(s.Action) == toset(["kms:Sign", "kms:DescribeKey"])
    ]) == 1])
    error_message = "every key must allow the onboarding role exactly kms:Sign and kms:DescribeKey"
  }

  assert {
    condition = alltrue([for k, v in aws_kms_external_key.key : toset([for s in jsondecode(v.policy).Statement : s.Principal.AWS]) == toset([
      "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root",
      aws_iam_role.exchange.arn,
      aws_iam_role.onboarding.arn,
    ])])
    error_message = "a key policy names only the account root and the two roles (no agent)"
  }

  assert {
    condition = alltrue([for k, v in aws_kms_external_key.key : length([
      for s in jsondecode(v.policy).Statement : s
      if s.Principal.AWS == "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root" &&
      (anytrue([for a in s.Action : strcontains(a, "*")]) || contains(s.Action, "kms:CreateGrant"))
    ]) == 0])
    error_message = "the root statement must have no wildcard and no kms:CreateGrant"
  }

  # negative: nobody else may sign or import, wildcards included
  assert {
    condition = alltrue(flatten([for k, v in aws_kms_external_key.key : [
      for s in jsondecode(v.policy).Statement : [
        for a in s.Action : !(
          a == "kms:Sign" || a == "kms:ImportKeyMaterial" || a == "kms:GetParametersForImport" ||
          (endswith(a, "*") && (
            startswith("kms:Sign", trimsuffix(a, "*")) ||
            startswith("kms:ImportKeyMaterial", trimsuffix(a, "*")) ||
            startswith("kms:GetParametersForImport", trimsuffix(a, "*"))
          ))
        )
      ] if s.Principal.AWS == "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root"
    ]]))
    error_message = "the account root must not be able to sign or import"
  }

  # IAM identity policies must not grant KMS at all
  assert {
    condition = alltrue([for p in concat(
      [aws_iam_role_policy.exchange_data.policy, aws_iam_role_policy.onboarding_data.policy],
      [aws_iam_role_policy.exchange_secrets[0].policy, aws_iam_role_policy.onboarding_secrets[0].policy],
    ) : !strcontains(p, "kms:")])
    error_message = "identity policies must not mention KMS"
  }
}

run "webhook_secret_access" {
  command = apply

  assert {
    condition = toset(flatten([for s in jsondecode(aws_iam_role_policy.exchange_secrets[0].policy).Statement : s.Action])) == toset(["secretsmanager:GetSecretValue"]) && toset(flatten([for s in jsondecode(aws_iam_role_policy.exchange_secrets[0].policy).Statement : s.Resource])) == toset([
      "arn:aws:secretsmanager:eu-north-1:000000000000:secret:deps",
      "arn:aws:secretsmanager:eu-north-1:000000000000:secret:deps-next",
    ])
    error_message = "exchange reads, and only reads, the two webhook secrets"
  }

  assert {
    condition = toset(flatten([for s in jsondecode(aws_iam_role_policy.onboarding_secrets[0].policy).Statement : s.Action])) == toset(["secretsmanager:GetSecretValue"]) && toset(flatten([for s in jsondecode(aws_iam_role_policy.onboarding_secrets[0].policy).Statement : s.Resource])) == toset([
      "arn:aws:secretsmanager:eu-north-1:000000000000:secret:deps",
      "arn:aws:secretsmanager:eu-north-1:000000000000:secret:deps-next",
    ])
    error_message = "onboarding reads, and only reads, the two webhook secrets"
  }
}

run "audit_export_object_lock" {
  command = plan

  assert {
    condition     = aws_s3_bucket.audit_export.object_lock_enabled
    error_message = "the audit export bucket needs Object Lock"
  }

  assert {
    condition     = aws_s3_bucket_object_lock_configuration.audit_export.rule[0].default_retention[0].mode == "GOVERNANCE" && aws_s3_bucket_object_lock_configuration.audit_export.rule[0].default_retention[0].days == 365
    error_message = "default retention is GOVERNANCE 365 days in dev"
  }
}

run "function_logs_scoped" {
  command = apply

  assert {
    condition = toset(keys(aws_iam_role_policy.function_logs)) == toset(["exchange", "onboarding"]) && alltrue([
      for k, p in aws_iam_role_policy.function_logs :
      toset(flatten([for s in jsondecode(p.policy).Statement : s.Action])) == toset(["logs:CreateLogStream", "logs:PutLogEvents"])
    ])
    error_message = "each function role writes only its own function log group"
  }

  assert {
    condition = alltrue([
      for k, p in aws_iam_role_policy.function_logs :
      toset(flatten([for s in jsondecode(p.policy).Statement : s.Resource])) == toset(["${aws_cloudwatch_log_group.function[k].arn}:*"])
    ]) && aws_cloudwatch_log_group.function["exchange"].arn != aws_cloudwatch_log_group.function["onboarding"].arn
    error_message = "each role's log permission covers only its own function log group"
  }

  assert {
    condition     = alltrue([for k, g in aws_cloudwatch_log_group.function : g.name == "/aws/lambda/ibroker-${k}"])
    error_message = "function log groups are /aws/lambda/<function>"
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
    condition     = output.exchange_url == null && output.onboarding_url == null
    error_message = "URLs are null when compute is disabled"
  }

  assert {
    condition     = length(aws_cloudwatch_log_group.function) == 0
    error_message = "no function log groups without functions"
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
    condition     = aws_lambda_function.exchange[0].role == aws_iam_role.exchange.arn && aws_lambda_function.onboarding[0].role == aws_iam_role.onboarding.arn && aws_iam_role.exchange.arn != aws_iam_role.onboarding.arn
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

run "agent_off_by_default" {
  command = plan

  assert {
    condition     = length(aws_iam_role.agent) + length(aws_iam_role_policy.agent_secrets) + length(aws_lambda_function.agent) + length(aws_lambda_function_url.agent) + length(aws_lambda_permission.agent_url) + length(aws_lambda_layer_version.agent_config) + length(aws_cloudwatch_log_group.agent) + length(aws_iam_role_policy.agent_logs) == 0
    error_message = "the agent and its IAM exist only when onboarding_agent is true"
  }

  assert {
    condition     = output.agent_url == null && output.agent_identity == null
    error_message = "agent outputs are null while the agent is off"
  }
}

run "agent_on_creates_import_only_identity" {
  command = apply

  variables {
    onboarding_agent  = true
    agent_config_yaml = "agent:\n  owner_id: 152985083\n"
  }

  override_resource {
    target = aws_cloudwatch_log_group.agent[0]
    values = { arn = "arn:aws:logs:eu-north-1:000000000000:log-group:/aws/lambda/ibroker-agent" }
  }

  assert {
    condition     = output.agent_identity == "arn:aws:iam::000000000000:role/agent" && output.agent_url != null
    error_message = "agent outputs feed owner.yaml onboarding_agent"
  }

  # on every slot key the agent may import, describe and nothing else
  assert {
    condition = alltrue([for k, v in aws_kms_external_key.key : length([
      for s in jsondecode(v.policy).Statement : s
      if s.Principal.AWS == aws_iam_role.agent[0].arn && toset(s.Action) == toset(["kms:GetParametersForImport", "kms:ImportKeyMaterial", "kms:DescribeKey"])
      ]) == 1 && toset([for s in jsondecode(v.policy).Statement : s.Principal.AWS]) == toset([
      "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root",
      aws_iam_role.exchange.arn,
      aws_iam_role.onboarding.arn,
      aws_iam_role.agent[0].arn,
    ])])
    error_message = "each key policy gives the agent exactly the import actions and names no other principal"
  }

  assert {
    condition = toset(flatten([for s in jsondecode(aws_iam_role_policy.agent_secrets[0].policy).Statement : s.Action])) == toset(["secretsmanager:PutSecretValue"]) && toset(flatten([for s in jsondecode(aws_iam_role_policy.agent_secrets[0].policy).Statement : s.Resource])) == toset([
      "arn:aws:secretsmanager:eu-north-1:000000000000:secret:deps",
      "arn:aws:secretsmanager:eu-north-1:000000000000:secret:deps-next",
    ])
    error_message = "the agent writes, and only writes, the two webhook secrets"
  }

  assert {
    condition     = !strcontains(aws_iam_role_policy.agent_secrets[0].policy, "kms:") && !strcontains(aws_iam_role_policy.agent_logs[0].policy, "kms:")
    error_message = "agent identity policies must not mention KMS"
  }

  assert {
    condition     = aws_lambda_function_url.agent[0].authorization_type == "NONE" && aws_lambda_function.agent[0].environment[0].variables["IBROKER_MODE"] == "onboarding-agent" && aws_lambda_function.agent[0].role == aws_iam_role.agent[0].arn
    error_message = "the agent runs in onboarding-agent mode as its own role behind a function URL"
  }
}

run "agent_requires_config" {
  command = plan

  variables {
    onboarding_agent = true
  }

  expect_failures = [aws_lambda_function.agent]
}

run "broker_has_no_import" {
  command = apply

  variables {
    onboarding_agent  = true
    agent_config_yaml = "agent:\n  owner_id: 152985083\n"
  }

  override_resource {
    target = aws_cloudwatch_log_group.agent[0]
    values = { arn = "arn:aws:logs:eu-north-1:000000000000:log-group:/aws/lambda/ibroker-agent" }
  }

  # A-38: no key policy statement and no identity policy gives exchange or onboarding import or secret writes
  assert {
    condition = alltrue(flatten([for k, v in aws_kms_external_key.key : [
      for s in jsondecode(v.policy).Statement :
      !anytrue([for a in s.Action : a == "kms:ImportKeyMaterial" || a == "kms:GetParametersForImport" || a == "kms:*" || a == "kms:Import*" || a == "kms:Get*"])
      if s.Principal.AWS == aws_iam_role.exchange.arn || s.Principal.AWS == aws_iam_role.onboarding.arn
    ]]))
    error_message = "no key policy statement grants import to exchange or onboarding"
  }

  assert {
    condition = alltrue([for p in [
      aws_iam_role_policy.exchange_data.policy, aws_iam_role_policy.onboarding_data.policy,
      aws_iam_role_policy.exchange_secrets[0].policy, aws_iam_role_policy.onboarding_secrets[0].policy,
      aws_iam_role_policy.function_logs["exchange"].policy, aws_iam_role_policy.function_logs["onboarding"].policy,
      ] : !strcontains(p, "PutSecretValue") && !strcontains(p, "kms:") && !strcontains(p, "secretsmanager:*")
    ])
    error_message = "no exchange or onboarding identity policy writes secrets or touches KMS"
  }
}

run "agent_without_broker_compute" {
  command = apply

  variables {
    onboarding_agent  = true
    compute_enabled   = false
    agent_config_yaml = "agent:\n  owner_id: 152985083\n"
  }

  override_resource {
    target = aws_cloudwatch_log_group.agent[0]
    values = { arn = "arn:aws:logs:eu-north-1:000000000000:log-group:/aws/lambda/ibroker-agent" }
  }

  assert {
    condition     = length(aws_lambda_function.agent) == 1 && output.agent_url != null && output.agent_identity != null
    error_message = "the agent Lambda and URL exist without broker compute"
  }

  assert {
    condition     = length(aws_lambda_function.exchange) + length(aws_lambda_function.onboarding) + length(aws_apigatewayv2_api.broker) == 0
    error_message = "no broker compute alongside the agent"
  }
}
