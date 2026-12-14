#!/usr/bin/env bash
# SP-19 (Phase 3, with owner, real GCP and AWS): do GCP and AWS accept the agent's cloud identity
# token as SPEC §10 describes it? The script builds the two small cloud programs, prints the exact
# owner commands, and checks a token or proof from stdin with the broker's verifiers. It never
# runs a cloud command itself and never prints a token.
#
#   sp-19.sh steps  gcp|aws   print the owner steps for one provider
#   sp-19.sh build  gcp|aws   build the cloud program into $SPIKE_STATE/sp19/<provider>
#   sp-19.sh verify gcp|aws   read the token from stdin, verify it, record the row in SP-19.md
set -euo pipefail
# shellcheck source=../phase2/lib.sh
. "$(dirname "$0")/../phase2/lib.sh"

# The only AWS profile this spike accepts. It is a personal profile, set up in RUNBOOK (Phase 3).
AWS_SPIKE_PROFILE=ibroker-sp19
SP19_NAME=ibroker-sp19
OUT=$STATE/sp19

usage() { sed -n '2,10p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 2; }

guard() {
  [ "${SPIKE_CONFIRM_PHASE3:-}" = 1 ] || die "SP-19 touches real cloud accounts. Do it together with the owner, then set SPIKE_CONFIRM_PHASE3=1."
  [ -n "${SP19_AUDIENCE:-}" ] || die "set SP19_AUDIENCE to the broker URL (the audience of the token)"
  case $1 in
    gcp) : "${SP19_GCP_PROJECT:?set SP19_GCP_PROJECT}" "${SP19_GCP_REGION:?set SP19_GCP_REGION}" ;;
    aws)
      [ -n "${AWS_PROFILE:-}" ] || die "set AWS_PROFILE=$AWS_SPIKE_PROFILE (RUNBOOK); the default profile is refused"
      [ "$AWS_PROFILE" = "$AWS_SPIKE_PROFILE" ] || die "AWS_PROFILE is '$AWS_PROFILE'; only '$AWS_SPIKE_PROFILE' (RUNBOOK) is accepted"
      [ -z "${AWS_ACCESS_KEY_ID:-}${AWS_SESSION_TOKEN:-}" ] || die "unset AWS_ACCESS_KEY_ID and AWS_SESSION_TOKEN: only the profile $AWS_SPIKE_PROFILE is used"
      : "${SP19_AWS_ACCOUNT:?set SP19_AWS_ACCOUNT (the 12-digit account of $AWS_SPIKE_PROFILE)}" "${SP19_AWS_REGION:?set SP19_AWS_REGION}"
      ;;
    *) usage ;;
  esac
}

gcp_sa() { echo "$SP19_NAME@$SP19_GCP_PROJECT.iam.gserviceaccount.com"; }
# The role has an IAM path on purpose: the broker must strip it when it matches (agentid.stripRolePath).
aws_role_arn() { echo "arn:aws:iam::$SP19_AWS_ACCOUNT:role/spike/$SP19_NAME"; }

build() {
  need go
  mkdir -p "$OUT/$1"
  case $1 in
    gcp)
      (cd "$ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o "$OUT/gcp/sp19mint" ./test/spikes/phase3/cmd/sp19mint)
      printf 'FROM scratch\nCOPY sp19mint /sp19mint\nENTRYPOINT ["/sp19mint", "gcp"]\n' >"$OUT/gcp/Dockerfile"
      echo "built $OUT/gcp (Dockerfile + sp19mint)"
      ;;
    aws)
      need zip
      (cd "$ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o "$OUT/aws/bootstrap" ./test/spikes/phase3/cmd/sp19mint)
      (cd "$OUT/aws" && rm -f function.zip && zip -q function.zip bootstrap)
      echo "built $OUT/aws/function.zip (custom runtime bootstrap, arm64)"
      ;;
  esac
}

steps_gcp() {
  local sa p=$SP19_GCP_PROJECT r=$SP19_GCP_REGION
  sa=$(gcp_sa)
  cat <<STEPS
SP-19 GCP: a Cloud Run service with the agent's service account serves its metadata ID token.
Registered identity (owner.yaml gcp_service_account): $sa
Audience (the broker URL): $SP19_AUDIENCE

1. Create the agent service account:
   gcloud iam service-accounts create $SP19_NAME --project $p
2. Build the program and image context:
   $0 build gcp
3. Deploy it as the agent (IAM-protected, no public access):
   gcloud run deploy $SP19_NAME --project $p --region $r --source $OUT/gcp \\
     --service-account $sa --no-allow-unauthenticated --set-env-vars SP19_AUDIENCE=$SP19_AUDIENCE
4. Fetch the token and verify it. The token goes through the pipe only:
   curl -fsS -H "Authorization: Bearer \$(gcloud auth print-identity-token)" \\
     "\$(gcloud run services describe $SP19_NAME --project $p --region $r --format 'value(status.url)')" |
     SPIKE_CONFIRM_PHASE3=1 $0 verify gcp
5. Clean up:
   gcloud run services delete $SP19_NAME --project $p --region $r
   gcloud iam service-accounts delete $sa --project $p
STEPS
}

steps_aws() {
  local role
  role=$(aws_role_arn)
  cat <<STEPS
SP-19 AWS: a Lambda with the agent's role produces the presigned sts:GetCallerIdentity proof,
signed with X-Ibroker-Audience, exactly as internal/agent builds it (agent.AWSTokenSource).
Profile: $AWS_PROFILE (never the default profile). Region: $SP19_AWS_REGION.
Registered identity (owner.yaml aws_role_arn, with a path): $role
Audience (the broker URL): $SP19_AUDIENCE

1. Create the agent role (with the path /spike/):
   aws iam create-role --role-name $SP19_NAME --path /spike/ --assume-role-policy-document '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"}]}'
   aws iam attach-role-policy --role-name $SP19_NAME --policy-arn arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole
2. Build the program:
   $0 build aws
3. Create the function (wait until the role is usable; retry once on "cannot be assumed"):
   aws lambda create-function --region $SP19_AWS_REGION --function-name $SP19_NAME --runtime provided.al2023 \\
     --architectures arm64 --handler bootstrap --role $role --zip-file fileb://$OUT/aws/function.zip \\
     --environment 'Variables={SP19_AUDIENCE=$SP19_AUDIENCE}'
4. Invoke it and verify the proof. The proof sits in a private temporary file, then the pipe, then is removed:
   (umask 077; f=\$(mktemp); aws lambda invoke --region $SP19_AWS_REGION --function-name $SP19_NAME "\$f" >/dev/null &&
     jq -r . "\$f" | SPIKE_CONFIRM_PHASE3=1 $0 verify aws; rm -f "\$f")
5. Clean up:
   aws lambda delete-function --region $SP19_AWS_REGION --function-name $SP19_NAME
   aws iam detach-role-policy --role-name $SP19_NAME --policy-arn arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole
   aws iam delete-role --role-name $SP19_NAME
Run the commands with AWS_PROFILE=$AWS_SPIKE_PROFILE exported.
STEPS
}

# verify <gcp|aws>: stdin is the token or proof; only the verdict lines are kept.
verify() {
  need go
  local registered label out rc=0
  case $1 in
    gcp) registered=$(gcp_sa); label="(GCP) metadata ID token of $registered, audience $SP19_AUDIENCE, through agentid.NewGCP" ;;
    aws) registered=$(aws_role_arn); label="(AWS) presigned GetCallerIdentity from Lambda, role $registered, through agentid.NewAWS" ;;
  esac
  export SP_KEEP=1
  sp_begin 19 "GCP and AWS accept the agent's cloud identity token" \
    "Real GCP (Cloud Run service) and real AWS (Lambda), set up with the owner (Phase 3 RUNBOOK). The cloud program is test/spikes/phase3/cmd/sp19mint, which calls agent.GCPTokenSource and agent.AWSTokenSource. Verification is test/spikes/phase3/cmd/sp19verify with agentid.NewGCP and agentid.NewAWS. The token is never stored or printed. Run in two parts; rows of an earlier part are kept."
  out=$(cd "$ROOT" && go run ./test/spikes/phase3/cmd/sp19verify -provider "$1" -audience "$SP19_AUDIENCE" -registered "$registered") || rc=$?
  [ -n "$out" ] || out="no verdict (exit $rc)"
  sp_row "$label" "${out//$'\n'/; }"
  local rows="${SP_ROWS[*]}" gcp=false aws=false
  case $rows in *"(GCP)"*"verdict: ACCEPTED; principal: "*"matches registered: true"*) gcp=true ;; esac
  case $rows in *"(AWS)"*"verdict: ACCEPTED; principal: "*"matches registered: true"*) aws=true ;; esac
  if [ "$rc" != 0 ]; then
    sp_end FAIL "$1 did not accept the identity as §10 describes. Open: fix §10 or the agent's token source before Phase 3 is closed."
  elif [ "$gcp" = true ] && [ "$aws" = true ]; then
    sp_end PASS "GCP and AWS accept the tokens as §10 describes: the ID token with the broker URL as audience matches the registered service account, and the presigned GetCallerIdentity with the signed X-Ibroker-Audience header matches the registered role ARN with the IAM path stripped."
  else
    sp_end PARTIAL "$1 passed; the other provider is open."
  fi
  return "$rc"
}

[ $# -eq 2 ] || usage
cmd=$1 prov=$2
case $cmd in steps | build | verify) ;; *) usage ;; esac
guard "$prov"
case $cmd in
  steps) "steps_$prov" ;;
  build) build "$prov" ;;
  verify) verify "$prov" ;;
esac
