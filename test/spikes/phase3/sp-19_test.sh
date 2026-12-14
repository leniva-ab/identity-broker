#!/usr/bin/env bash
# Offline test of sp-19.sh: its guards and its verdict logic, with a fake aws and a fake verifier.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
SCRIPT=$HERE/sp-19.sh
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/bin"

cat >"$TMP/bin/aws" <<'FAKE'
#!/usr/bin/env bash
echo "${FAKE_AWS_ACCOUNT:-123456789012}"
FAKE
# The verifier answers per provider from FAKE_GCP / FAKE_AWS: ok, reject or usage.
cat >"$TMP/verifier" <<'FAKE'
#!/usr/bin/env bash
case $2 in gcp) mode=$FAKE_GCP ;; *) mode=$FAKE_AWS ;; esac
case $mode in
  ok) printf 'verdict: ACCEPTED\nprincipal: x\nmatches registered: true\n' ;;
  reject) printf 'verdict: REJECTED\nreason: OIDC_INVALID\n'; exit 1 ;;
  usage) exit 2 ;;
esac
FAKE
chmod +x "$TMP/bin/aws" "$TMP/verifier"

fails=0
fail() { echo "FAIL: $*" >&2; fails=$((fails + 1)); }

base_env=(PATH="$TMP/bin:$PATH" SPIKE_STATE="$TMP/state" SPIKE_RESULTS_DIR="$TMP/results"
  SP19_AUDIENCE=https://broker.example SP19_GCP_PROJECT=p SP19_GCP_REGION=r
  SP19_AWS_ACCOUNT=123456789012 SP19_AWS_REGION=eu-north-1 AWS_PROFILE=ibroker-sp19 SP19_VERIFIER="$TMP/verifier")

# expect_refusal <name> <message fragment> <env...> -- <args...>
expect_refusal() {
  local name=$1 frag=$2 out rc=0
  shift 2
  local envs=() args=()
  while [ "$1" != -- ]; do envs+=("$1"); shift; done
  shift
  args=("$@")
  out=$(env -u AWS_ACCESS_KEY_ID -u AWS_SESSION_TOKEN "${base_env[@]}" "${envs[@]}" "$SCRIPT" "${args[@]}" 2>&1) || rc=$?
  if [ "$rc" = 0 ] || [[ $out != *"$frag"* ]]; then fail "$name: rc=$rc out=$out"; fi
}

expect_refusal "no confirm" "SPIKE_CONFIRM_PHASE3=1" SPIKE_CONFIRM_PHASE3= -- steps gcp
expect_refusal "confirm other than 1" "SPIKE_CONFIRM_PHASE3=1" SPIKE_CONFIRM_PHASE3=yes -- steps aws
expect_refusal "default profile" "only 'ibroker-sp19'" SPIKE_CONFIRM_PHASE3=1 AWS_PROFILE=default -- steps aws
expect_refusal "no profile" "set AWS_PROFILE" SPIKE_CONFIRM_PHASE3=1 AWS_PROFILE= -- steps aws
expect_refusal "ambient keys" "unset AWS_ACCESS_KEY_ID" SPIKE_CONFIRM_PHASE3=1 AWS_ACCESS_KEY_ID=x -- steps aws
expect_refusal "wrong account" "not SP19_AWS_ACCOUNT" SPIKE_CONFIRM_PHASE3=1 FAKE_AWS_ACCOUNT=999999999999 -- steps aws

# Every printed aws command names the profile; the clean-up lists are complete.
steps=$(env "${base_env[@]}" SPIKE_CONFIRM_PHASE3=1 "$SCRIPT" steps aws)
if grep -E '(^|[ (])aws (iam|lambda|logs) ' <<<"$steps" | grep -v -- '--profile ibroker-sp19' >/dev/null; then fail "an aws command lacks --profile"; fi
[[ $steps == *"/aws/lambda/ibroker-sp19"* ]] || fail "no log group clean-up"
steps=$(env "${base_env[@]}" SPIKE_CONFIRM_PHASE3=1 "$SCRIPT" steps gcp)
for frag in cloud-run-source-deploy run-sources-p-r allUsers; do
  [[ $steps == *"$frag"* ]] || fail "gcp steps lack $frag"
done

# verdict <gcp mode> <aws mode> -> the verdict line of SP-19.md after verify gcp, verify aws.
verdict() {
  rm -rf "$TMP/results"
  mkdir -p "$TMP/results"
  local p
  for p in gcp aws; do
    env "${base_env[@]}" SPIKE_CONFIRM_PHASE3=1 FAKE_GCP="$1" FAKE_AWS="$2" "$SCRIPT" verify "$p" </dev/null >/dev/null 2>&1 || true
  done
  sed -n '/^## Verdict/,/^## Consequence/p' "$TMP/results/SP-19.md" | sed -n 3p
}

check() { # check <gcp> <aws> <want>
  local got
  got=$(verdict "$1" "$2")
  [ "$got" = "$3" ] || fail "gcp=$1 aws=$2: verdict '$got', want '$3'"
}
check ok ok PASS
check reject ok FAIL
check ok reject FAIL
check usage ok PARTIAL
check ok usage PARTIAL

[ "$fails" = 0 ] || exit 1
echo "sp-19_test: ok"
