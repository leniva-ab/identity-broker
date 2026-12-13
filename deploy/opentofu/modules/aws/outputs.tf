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
