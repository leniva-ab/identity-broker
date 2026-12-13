# SP-3: AWS emulator supports SP-2's KMS calls from the Go SDK

Date: 2026-12-12. Test: `TestSP3KMSImportSign` in `internal/custody/awskms/sp3_emulator_test.go`
(build tag `emulator`, run by `make test-emulators-aws`).

## Verdict

PASS (KMS import/sign). Lambda behind API Gateway: NOT SUPPORTED by aws-emulator 1.0.1213 (see
"Lambda behind API Gateway" below); stays OPEN for real AWS (SP-2).

The emulator creates an `EXTERNAL` RSA_2048 key, hands out import parameters, imports an
externally generated RSA 2048 key (`RSA_AES_KEY_WRAP_SHA_256`), and signs a digest with
`RSASSA_PKCS1_V1_5_SHA_256`. The signature verifies with Go `crypto/rsa` against the public half of
the key we generated. AWS custody is therefore emulator-verified, not "fake only". Floci was not
needed. SP-2 itself (real AWS KMS) stays unverified, as the spec says.

## Emulator

- Product: `aws/aws-emulator` (https://github.com/aws/aws-emulator), release v1.0.1213 (latest
  checked live on 2026-12-12; the brief named v1.0.385). `aws-emulator --version`: release date
  2026.12.12, commit b3144341a8ad1cde432a6ef41ac5405377c797fc. Package version 1.0.1213.1.
- No prebuilt container image exists (`aws/aws-emulator` is not on Docker Hub, and the
  vendor documents building one). `test/emulators/aws/Dockerfile` builds it from the vendor RPM
  (`downloads.aws.com`, only `LTS/latest` is downloadable, versioned URLs return 403).
- Pins: base image `public.ecr.aws/amazonlinux/amazonlinux:2023-minimal@sha256:61651abb4788ccd16a5b9425e6f0827798b9750ec9d038b2e8c23181972edcfa`;
  RPM sha256 `40a2ae4b5fd7f5b9de6d2cd83abd79ee665c51b6c09bcdb89050474ecf29dc66` (aarch64) and
  `f76f2eabf0be967fb6a3456b08a9e37f9e3c24b51eadff3a0f77a418194c562a` (x86_64). When upstream
  publishes a new LTS build the checksum fails the image build; update the pins and this file then.
- Served over HTTPS with a self-signed certificate on 9297; the test run copies `ca.pem` out of the
  container and hands it to the SDK through `AWS_CA_BUNDLE`. Started with `--auth off`: with auth on
  the emulator generates its own key pair, which would defeat "random dummy credentials". The port
  is published on 127.0.0.1 only.

## Calls and results (Go SDK v2, kms v1.64.1)

| Call | Result |
|---|---|
| `CreateKey` Origin EXTERNAL, KeySpec RSA_2048, KeyUsage SIGN_VERIFY | ok; KeyState `PendingImport` |
| `GetParametersForImport` RSA_AES_KEY_WRAP_SHA_256, RSA_4096 | ok; 32 B import token, 550 B SPKI public key (RSA 4096), valid for 24 h |
| wrap (client side) | RSA-OAEP-SHA256 of an ephemeral AES-256 key, then AES-KWP (RFC 5649, `internal/kwp`) of the PKCS#8 DER |
| `ImportKeyMaterial` KEY_MATERIAL_DOES_NOT_EXPIRE | ok |
| `DescribeKey` | KeyState `Enabled` |
| `Sign` MessageType DIGEST, RSASSA_PKCS1_V1_5_SHA_256 | ok; 256 B signature |
| `rsa.VerifyPKCS1v15` with our public key | ok |

Adapter contract suites also pass on it: `RunKeyCustody` (`Describe` missing/PendingImport/Enabled,
sign on empty key fails, import into a missing slot or an enabled key fails), `RunStateStore`
(DynamoDB, including the 50-goroutine races, with and without an injected clock), `RunSecretStore`.
CloudWatch Logs has its own tests (the record JSON round trips through `GetLogEvents`).

## Gaps and notes

- `GetParametersForImport` takes a key id, not an alias (as on AWS), so `Import` resolves the alias
  with `DescribeKey` first.
- Emulator state is in memory and has no reset route; every `make test-emulators-aws` run starts a fresh one.
- The emulator needs no real clock fidelity for key expiry; we import with
  KEY_MATERIAL_DOES_NOT_EXPIRE, so no expiry behaviour was exercised.
- Not probed: rejection of tampered key material, aliases pointing at keys in other states, and
  IAM-style per-key permissions (emulator is not a security boundary). Those need real AWS (SP-2).
- Throttling and 5xx mapping to `core.ErrUnavailable` is tested against in-process stub servers,
  because the emulator cannot be told to fail.

## Lambda behind API Gateway (checked in Task 23)

NOT SUPPORTED by aws-emulator 1.0.1213 (release 2026.12.12, commit b3144341a8ad) — stays OPEN for real AWS (SP-2).

Probe on 2026-12-12 against the running emulator (SigV4 requests, auth off), one call per service
name:

| Service (SigV4 scope) | Request | Answer |
|---|---|---|
| `lambda` | `GET /2015-03-31/functions` | 404 `UnknownService`: no emulated service is registered for 'lambda' |
| `apigateway` | `GET /v2/apis` and `GET /restapis` | 404 `UnknownService`: no emulated service is registered for 'apigateway' |
| `apigatewayv2`, `execute-api`, `lambda-runtime` | POST | 404 `UnknownService` |

The same probe reaches `kms`, `logs`, `sts` and `iam` (they answer with service errors for the
empty request), so the emulator routes by scope and only these services are missing. `--help` lists
no service flags and the `__admin` routes only offer `/health`. A Lambda deployment of the broker
(`provided.al2023`, arm64 zip of the same binary, `AWS_LAMBDA_RUNTIME_API` path in `ibroker serve`)
behind an HTTP API therefore cannot be exercised locally. What is covered instead: the Lambda
runtime loop and the API Gateway HTTP API v2 event translation have in-process tests
(`internal/server/lambda_test.go`), and the compose suite runs the same binary as a container.
The deployed Lambda + API Gateway path stays unverified until SP-2 runs on a real AWS account.

## Emulator version change (2026-12-13)

The emulator is only downloadable as `LTS/latest`, so the checksum pin broke on upstream's next
release. `make aws-emulator-pin` re-pinned it on 2026-12-13 to aws-emulator package version
1.0.1218-1 (previously 1.0.1213.1, the version of all results above). The results above stay as
recorded for 1.0.1213; the AWS suites (`make test-emulators-aws`, `make e2e`) were re-run on 1.0.1218-1
and passed: contract tests for DynamoDB, KMS, Secrets Manager and audit, plus compose `TestComposeAWS`.
The Lambda behind API Gateway probe above was not repeated.
