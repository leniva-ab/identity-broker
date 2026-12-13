terraform {
  required_version = ">= 1.13.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "= 6.75.0"
    }
  }
}

variable "endpoint" {
  description = "Base URL of the local AWS emulator."
  type        = string

  validation {
    condition     = can(regex("^https://(127\\.0\\.0\\.1|localhost)(:[0-9]+)?$", var.endpoint))
    error_message = "endpoint must be a loopback https URL: this configuration must never reach real AWS."
  }
}

# Credentials come from AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY (random per run) and the CA from AWS_CA_BUNDLE.
provider "aws" {
  region                      = "us-east-1"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
  s3_use_path_style           = true

  endpoints {
    kms            = var.endpoint
    dynamodb       = var.endpoint
    secretsmanager = var.endpoint
    logs           = var.endpoint
    s3             = var.endpoint
    iam            = var.endpoint
    sts            = var.endpoint
  }
}

module "broker" {
  source = "../../modules/aws"

  ibroker_version = "v0.0.0-emulator"
  config_yaml     = "cloud: aws\n"
  compute_enabled = false

  owners = [{
    owner_id = 152985083
    login    = "leniva-ab"
    roles = [
      { role = "release", events = [] },
      { role = "deps-approve", events = ["pull_request"] },
    ]
  }]
}

output "key_refs" {
  value = module.broker.key_refs
}
