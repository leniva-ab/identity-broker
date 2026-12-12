# identity-broker

Gives CI jobs short-lived, narrowly scoped GitHub App tokens in exchange for their own OIDC identity, under central policy. Creates the organization's GitHub Apps and keeps their private keys only in a cloud KMS. Runs on GCP or AWS.

**Status:** specification draft. No implementation yet.

## Read in order

1. [docs/SPEC.md](docs/SPEC.md): purpose, requirements, tests, milestones.
2. [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): components, sequences, cloud mapping.
3. [docs/SECURITY.md](docs/SECURITY.md): credentials, trust boundaries, threats.
