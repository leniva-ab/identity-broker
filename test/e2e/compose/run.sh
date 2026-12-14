#!/usr/bin/env bash
# Runs the compose end-to-end suite for each variant given (default: aws gcp): builds the image,
# starts the stack, runs TestCompose<Variant> from the host, always tears the stack down, and
# merges the results into bin/contract-results-compose.json. Exits non-zero if any variant failed.
set -eu -o pipefail

cd "$(dirname "$0")/../../.."
COMPOSE=${COMPOSE:-docker-compose}
GO=${GO:-go}
variants=("$@")
[ ${#variants[@]} -gt 0 ] || variants=(aws gcp)
out=bin/e2e
export E2E_VERSION=${E2E_VERSION:-e2e}

rm -rf "$out"
mkdir -p "$out/certs"
"$GO" run ./test/fakes/cmd/fakes certs -out "$out/certs" -hosts fakes,localhost,127.0.0.1
sha=$("$GO" run ./cmd/ibroker policy bundle test/e2e/testdata/policy "$out/bundle.tar.gz")
sha=${sha#sha256:}

# The aws service sits behind the `aws` profile; only the aws variant enables it.
dc() {
  local profile=()
  [ "$variant" = aws ] && profile=(--profile aws)
  "$COMPOSE" -p "ibroker-e2e-$variant" ${profile[@]+"${profile[@]}"} -f compose.yaml -f "test/e2e/compose/$variant.yaml" "$@"
}

run_variant() {
  mkdir -p "$out/$variant"
  sed "s/@SHA@/$sha/" "test/e2e/compose/$variant.config.yaml" >"$out/$variant/config.yaml"
  cp "test/e2e/compose/$variant.agent.yaml" "$out/$variant/agent.yaml"
  export E2E_VARIANT=$variant
  E2E_AWS_KEY_ID=DUMMY$(openssl rand -hex 8)
  E2E_AWS_SECRET=$(openssl rand -hex 20)
  export E2E_AWS_KEY_ID E2E_AWS_SECRET

  local infra=(firestore fakes) status=0
  [ "$variant" = aws ] && infra=(aws fakes)
  dc build || return 1
  dc up -d --wait --wait-timeout 300 "${infra[@]}" || return 1
  if [ "$variant" = aws ]; then
    dc cp aws:/home/emulator/.aws/emulator/9297/ca.pem "$out/aws/aws-ca.pem" || return 1
    # docker cp keeps the emulator's 0600 mode; the brokers run as distroless nonroot.
    chmod 0644 "$out/aws/aws-ca.pem" || return 1
  fi
  dc up -d exchange onboarding agent || return 1

  local ctl exch onb agt
  exch="http://127.0.0.1:${E2E_EXCHANGE_PORT:-18080}"
  onb="http://127.0.0.1:${E2E_ONBOARDING_PORT:-18081}"
  agt="http://127.0.0.1:${E2E_AGENT_PORT:-18082}"
  ctl="http://127.0.0.1:${E2E_CONTROL_PORT:-19090}"
  local upper
  upper=$(echo "$variant" | tr '[:lower:]' '[:upper:]')
  # No shared AWS files, profiles, session tokens or endpoint overrides may reach the test process.
  # shellcheck disable=SC2046
  env -u AWS_PROFILE -u AWS_SESSION_TOKEN $(env | cut -d= -f1 | grep '^AWS_ENDPOINT_URL' | sed 's/^/-u /') \
    AWS_CONFIG_FILE=/dev/null AWS_SHARED_CREDENTIALS_FILE=/dev/null \
    AWS_ACCESS_KEY_ID="$E2E_AWS_KEY_ID" AWS_SECRET_ACCESS_KEY="$E2E_AWS_SECRET" \
    AWS_CA_BUNDLE="$PWD/$out/aws/aws-ca.pem" \
    IBROKER_E2E_AWS_ENDPOINT=https://127.0.0.1:9297 \
    IBROKER_E2E_EXCHANGE_URL="$exch" IBROKER_E2E_ONBOARDING_URL="$onb" IBROKER_E2E_AGENT_URL="$agt" IBROKER_E2E_CONTROL_URL="$ctl" \
    IBROKER_E2E_ISSUER=https://fakes:8441 IBROKER_E2E_VERSION="$E2E_VERSION" \
    "$GO" test -tags e2e -count=1 -v -run "^TestCompose${upper}\$" ./test/e2e/ 2>&1 | tee "$out/$variant.log" || status=$?
  # The results tool reads the JSON event stream; the log above is what a person reads.
  "$GO" tool test2json -p e2e <"$out/$variant.log" >"$out/$variant.json" || true
  if [ "$status" -ne 0 ]; then
    dc logs --no-color --tail 80 exchange onboarding agent fakes || true
  fi
  return "$status"
}

overall=0
for variant in "${variants[@]}"; do
  echo "== compose e2e: $variant"
  vstatus=0
  run_variant || vstatus=$?
  dc down -v --remove-orphans || true
  if [ "$vstatus" -ne 0 ]; then
    echo "compose e2e $variant FAILED (exit $vstatus)" >&2
    overall=1
  fi
done

jsons=()
for variant in "${variants[@]}"; do [ -f "$out/$variant.json" ] && jsons+=("$out/$variant.json"); done
if [ ${#jsons[@]} -gt 0 ]; then
  names=$(IFS=,; echo "${variants[*]}")
  cat "${jsons[@]}" | "$GO" run ./test/e2e/cmd/results -mode compose -variants "$names" -o bin/contract-results-compose.json || overall=1
else
  overall=1
fi
exit "$overall"
