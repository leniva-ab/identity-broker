#!/usr/bin/env bash
# Applies modules/aws (compute off) to the local AWS emulator, then requires that a second plan has
# no changes (SPEC 10). Credentials are random per run, no shared AWS files or endpoint overrides
# reach tofu, and the emulator is always torn down.
set -eu -o pipefail

cd "$(dirname "$0")/../../../.."
COMPOSE=${COMPOSE:-docker-compose}
TOFU=${TOFU:-tofu}
port=${AWS_EMULATOR_PORT:-9297}
dir=deploy/opentofu/test/aws-emulator
work=$(mktemp -d)
mkdir -p bin

teardown() {
  "$COMPOSE" --profile aws down -v || echo "compose down failed" >&2
  rm -rf "$work"
}
trap teardown EXIT

"$COMPOSE" --profile aws up -d --build --wait --wait-timeout 300 aws
"$COMPOSE" cp "aws:/home/emulator/.aws/emulator/$port/ca.pem" bin/aws-emulator-ca.pem

tf() {
  # shellcheck disable=SC2046
  env -u AWS_PROFILE -u AWS_SESSION_TOKEN $(env | cut -d= -f1 | grep '^AWS_ENDPOINT_URL' | sed 's/^/-u /') \
    AWS_CONFIG_FILE=/dev/null AWS_SHARED_CREDENTIALS_FILE=/dev/null \
    AWS_ACCESS_KEY_ID="$key_id" AWS_SECRET_ACCESS_KEY="$key_secret" \
    AWS_CA_BUNDLE="$PWD/bin/aws-emulator-ca.pem" \
    TF_DATA_DIR="$work/data" TF_IN_AUTOMATION=1 \
    "$TOFU" -chdir="$dir" "$@"
}

key_id=DUMMY$(openssl rand -hex 8)
key_secret=$(openssl rand -hex 20)
args=(-var "endpoint=https://127.0.0.1:$port" -state="$work/state.tfstate" -input=false)

tf init -backend=false -input=false
tf apply -auto-approve "${args[@]}"
# -detailed-exitcode: 0 no changes, 1 error, 2 changes; only 0 passes.
tf plan -detailed-exitcode "${args[@]}"
