# Phase 3 spikes (real GCP and AWS, with the owner)

Phase 3 needs real cloud accounts, so nothing here runs on its own. Every script refuses to run
without `SPIKE_CONFIRM_PHASE3=1`, which the owner sets once they sit at the terminal.

Prerequisites: `muximate profile` prints `personal`. Show URLs with `muximate cmux-browser-open`,
never `open`. Never use a work AWS profile or a work GCP project.

## SP-19: agent cloud identity

What it proves: a Cloud Run service with the agent's service account serves a metadata ID token whose
audience is the broker URL, and `agentid.NewGCP` accepts it and matches the registered service account;
a Lambda with the agent role produces the presigned `sts:GetCallerIdentity` proof with the signed
`X-Ibroker-Audience` header, and `agentid.NewAWS` accepts it and matches the registered role ARN with
the IAM path stripped. The role is created under `/spike/` on purpose.

Set up (the script reads these; it runs no cloud command itself):

| Variable | Meaning |
|---|---|
| `SPIKE_CONFIRM_PHASE3=1` | the owner is present |
| `SP19_AUDIENCE` | the broker URL, the audience of the token |
| `SP19_GCP_PROJECT`, `SP19_GCP_REGION` | a personal GCP project and Cloud Run region (GCP) |
| `AWS_PROFILE=ibroker-sp19` | the only accepted AWS profile: a personal account, named profile; the default profile and ambient `AWS_ACCESS_KEY_ID` are refused, and `aws sts get-caller-identity --profile ibroker-sp19` must report exactly `SP19_AWS_ACCOUNT` |
| `SP19_AWS_ACCOUNT`, `SP19_AWS_REGION` | the 12-digit account of that profile and the Lambda region (AWS) |

Run, per provider (`gcp` or `aws`):

1. `test/spikes/phase3/sp-19.sh steps <provider>` prints the exact commands, with your values filled in.
2. Run them in order. The token only travels through a pipe into `sp-19.sh verify <provider>`; the verifier
   prints the verdict and the principal and never the token. The verify step writes `test/spikes/SP-19.md`
   (`PARTIAL` after one provider, `PASS` after both).
3. Run the clean-up commands at the end of the steps.

Notes:

- `jq` is required (and `aws` for the AWS part). Every printed `aws` command carries `--profile ibroker-sp19`.
- The Cloud Run service must stay private. Step 4 of the GCP steps fails if `allUsers` or `allAuthenticatedUsers` is bound.
- The Lambda role has no policy: presigning needs none, so the function writes no logs. Attach
  `AWSLambdaBasicExecutionRole` only if you need to debug, and delete `/aws/lambda/ibroker-sp19` afterwards.
- Clean-up covers everything the steps create, including the Artifact Registry repository
  `cloud-run-source-deploy` (with its image) and the `run-sources-<project>-<region>` bucket the source deploy leaves.
- An exit 2 of the verifier (empty pipe, bad value) is recorded as an `ERROR` row and does not count as a failure.

Offline checks: `go test ./test/spikes/phase3/...`, `make lint-sh`, and `make test-sh` (the guards and the verdict logic of `sp-19.sh`, with fake `aws` and verifier).
