output "exchange_url" {
  description = "Base URL of the HTTP API (exchange routes); null when compute is disabled."
  value       = var.compute_enabled ? aws_apigatewayv2_stage.default[0].invoke_url : null
}

output "onboarding_url" {
  description = "Base URL of the HTTP API (onboarding routes); the same API as exchange_url, split by route."
  value       = var.compute_enabled ? aws_apigatewayv2_stage.default[0].invoke_url : null
}

output "key_refs" {
  description = "Every key ref, two slots per (owner, role)."
  value       = local.key_refs
}

output "exchange_identity" {
  description = "ARN of the exchange IAM role."
  value       = aws_iam_role.exchange.arn
}

output "onboarding_identity" {
  description = "ARN of the onboarding IAM role."
  value       = aws_iam_role.onboarding.arn
}

output "agent_url" {
  description = "Function URL of the onboarding agent for owner.yaml onboarding_agent; null while the agent or compute is off."
  value       = var.onboarding_agent && var.compute_enabled ? aws_lambda_function_url.agent[0].function_url : null
}

output "agent_identity" {
  description = "ARN of the agent IAM role for owner.yaml onboarding_agent; null while onboarding_agent is false."
  value       = var.onboarding_agent ? aws_iam_role.agent[0].arn : null
}
