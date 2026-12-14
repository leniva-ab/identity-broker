#!/usr/bin/env bash
# Shared functions of the Phase 2 spike kit. The sp-<n>.sh scripts source this file; the
# commands below also run directly: test/spikes/phase2/lib.sh <command>.
#
#   smee-new   create a smee.io channel (once) and remember it
#   bundle     render the policy template for the spike repositories, test it, build both bundles
#   up         start the laptop broker for the whole RUNBOOK session (no-op while it runs)
#   down       explicit teardown: every onboarded App and key in memory is lost
#   repos      create ibroker-spike-a/-b if missing and reset them to a known state
#   onboard    <role> [rotate|promote] [login]: App creation URL for the owner click
#   audit      print the broker's audit lines (JSON), or the one with a given audit ID
#   selftest   offline check: bundles, broker start, /healthz, then down by trap
#
# The broker keeps Apps and keys in memory only, so no script tears it down. Teardown is `down`.
set -euo pipefail

LIB_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd "$LIB_DIR/../../.." && pwd)
STATE=${SPIKE_STATE:-$ROOT/bin/spikes}
export SPIKE_STATE=$STATE

ORG=leniva-ab
USER_OWNER=aydabd
SPIKE_A=ibroker-spike-a
SPIKE_B=ibroker-spike-b
AUDIENCE=ibroker-phase2
ISSUER=https://fakes:8441
BROKER=http://127.0.0.1:8080
export SPIKE_CONTROL_PORT=${SPIKE_CONTROL_PORT:-19091}
CONTROL=http://127.0.0.1:$SPIKE_CONTROL_PORT
COMPOSE=${COMPOSE:-docker-compose}

if [ -z "${DOCKER_HOST:-}" ] && [ -S "$HOME/.colima/default/docker.sock" ]; then
  export DOCKER_HOST=unix://$HOME/.colima/default/docker.sock
fi

# The token of the last mint. It lives in this shell variable only, never in a file or an argument.
TOKEN=""
# Status and body of the last gh_call, revoke or mint.
STATUS=""
BODY=""

die() { echo "error: $*" >&2; exit 1; }
need() { command -v "$1" >/dev/null || die "$1 is required${2:+ ($2)}"; }

# --- identifiers ------------------------------------------------------------------------------

# rid <repo> [owner]: repository ID; SPIKE_ID_<REPO> overrides the lookup (offline runs).
rid() {
  local repo=$1 owner=${2:-$ORG} var
  var="SPIKE_ID_$(printf %s "$repo" | tr 'a-z-' 'A-Z_')"
  if [ -n "${!var:-}" ]; then echo "${!var}"; return; fi
  [ "${SPIKE_OFFLINE:-}" = 1 ] && die "offline run: set $var"
  gh api "repos/$owner/$repo" --jq .id || die "repository $owner/$repo not found; run lib.sh repos"
}

# uid <login>: owner ID of an organization or user; SPIKE_OWNER_ID_<LOGIN> overrides the lookup.
uid() {
  local login=$1 var
  var="SPIKE_OWNER_ID_$(printf %s "$login" | tr 'a-z-' 'A-Z_')"
  if [ -n "${!var:-}" ]; then echo "${!var}"; return; fi
  [ "${SPIKE_OFFLINE:-}" = 1 ] && die "offline run: set $var"
  gh api "users/$login" --jq .id
}

deps_id() {
  if [ -n "${SPIKE_DEPS_ID:-}" ]; then echo "$SPIKE_DEPS_ID"; return; fi
  [ "${SPIKE_OFFLINE:-}" = 1 ] && die "offline run: set SPIKE_DEPS_ID"
  gh api 'users/dependabot%5Bbot%5D' --jq .id
}

# --- policy bundles ---------------------------------------------------------------------------

ibroker_bin() {
  mkdir -p "$STATE"
  (cd "$ROOT" && go build -o "$STATE/ibroker" ./cmd/ibroker)
  echo "$STATE/ibroker"
}

# render_policy <login> <owner_id> <dest>: the policy template with the spike repository IDs.
# ibroker-spike-a/-b are the targets of pr-author and deploy-gate; deploy-gate guards gcp-dev.
render_policy() {
  local login=$1 oid=$2 dest=$3
  rm -rf "$dest"
  mkdir -p "$dest"
  cp -R "$ROOT/templates/identity-broker-policy/." "$dest/"
  rm -rf "$dest/.github" "$dest/CODEOWNERS" "$dest/README.md"
  local policy_id shared_id templates_id orgcfg_id manifest_id a_id b_id
  policy_id=$(rid identity-broker-policy)
  shared_id=$(rid shared-workflows)
  templates_id=$(rid repo-templates)
  orgcfg_id=$(rid org-config)
  manifest_id=$(rid platform-manifest)
  a_id=$(rid "$SPIKE_A")
  b_id=$(rid "$SPIKE_B")
  LOGIN=$login OWNER_ID=$oid POLICY_ID=$policy_id SHARED_ID=$shared_id TEMPLATES_ID=$templates_id \
    ORGCFG_ID=$orgcfg_id MANIFEST_ID=$manifest_id A_ID=$a_id B_ID=$b_id \
    find "$dest" -name '*.yaml' -exec perl -0pi -e '
      s/^(\s*)- \{ id: 2000002, name: platform-app \}/$1- { id: $ENV{A_ID}, name: ibroker-spike-a }\n$1- { id: $ENV{B_ID}, name: ibroker-spike-b }/mg;
      s/\bplatform-app\b/ibroker-spike-a/g;
      s/\b2000002\b/$ENV{A_ID}/g;
      s/\b9000001\b/$ENV{OWNER_ID}/g;
      s/\b1000001\b/$ENV{POLICY_ID}/g;
      s/\b1000002\b/$ENV{SHARED_ID}/g;
      s/\b1000003\b/$ENV{TEMPLATES_ID}/g;
      s/\b2000001\b/$ENV{ORGCFG_ID}/g;
      s/\b2000004\b/$ENV{MANIFEST_ID}/g;
      s/leniva-ab/$ENV{LOGIN}/g;
    ' {} +
  find "$dest" -path '*deploy-gate*' -name '*.yaml' -exec perl -pi -e 's/\bproduction\b/gcp-dev/g' {} +
}

# bundle: render, test and pack one bundle per owner; the hashes go to $STATE/bundles/<login>.sha256.
bundle() {
  local bin login oid sha dir
  bin=$(ibroker_bin)
  mkdir -p "$STATE/bundles"
  for login in "$ORG" "$USER_OWNER"; do
    oid=$(uid "$login")
    dir=$LIB_DIR/policy/$login
    render_policy "$login" "$oid" "$dir"
    "$bin" policy test "$dir" >&2
    sha=$("$bin" policy bundle "$dir" "$STATE/bundles/$login.tar.gz")
    sha=${sha#sha256:}
    echo "$sha" >"$STATE/bundles/$login.sha256"
    echo "bundle $login: sha256:$sha"
  done
}

# config: render config.yaml.tmpl into $STATE/config.yaml. The loader does no env expansion.
config() {
  [ -f "$STATE/bundles/$ORG.sha256" ] || die "run lib.sh bundle first"
  [ -n "${SMEE_URL:-}" ] || die "no smee channel: run lib.sh up (or set SMEE_URL)"
  DEPS_AUTHOR_ID=$(deps_id) ORG_ID=$(uid "$ORG") USER_ID=$(uid "$USER_OWNER") \
    POLICY_REPO_ID=$(rid identity-broker-policy) ORG_BUNDLE_SHA=$(<"$STATE/bundles/$ORG.sha256") \
    USER_BUNDLE_SHA=$(<"$STATE/bundles/$USER_OWNER.sha256") \
    perl -pe 's/\$\{(\w+)\}/defined $ENV{$1} ? $ENV{$1} : die "unset $1\n"/ge' \
    "$LIB_DIR/config.yaml.tmpl" >"$STATE/config.yaml"
}

smee-new() {
  mkdir -p "$STATE"
  local url
  url=$(curl -sS -o /dev/null -w '%{redirect_url}' https://smee.io/new)
  [[ $url == https://smee.io/* ]] || die "smee.io gave no channel ($url)"
  echo "$url" >"$STATE/smee_url"
  echo "smee channel: $url"
}

# --- the laptop broker ------------------------------------------------------------------------

# The compose file requires SMEE_URL even for commands that never start smeefwd; up sets the real
# channel, and the placeholder below is only ever interpolated, never connected to.
compose() {
  SMEE_URL=${SMEE_URL:-https://smee.io/not-used-by-this-command} \
    "$ROOT/test/with-buildx.sh" "$COMPOSE" -p "${SPIKE_PROJECT:-ibroker-phase2}" -f "$LIB_DIR/compose.yaml" "$@"
}

# pace: the fixed gap between two checks of a polling loop (every loop also has a SECONDS deadline).
pace() { sleep 2; }

certs() {
  [ -f "$STATE/certs/ca.pem" ] && return 0
  mkdir -p "$STATE/certs"
  (cd "$ROOT" && go run ./test/fakes/cmd/fakes certs -out "$STATE/certs" -hosts fakes,localhost,127.0.0.1)
}

wait_healthz() {
  local out sha
  out=$(curl -fsS --retry 60 --retry-delay 1 --retry-connrefused --retry-all-errors --max-time 5 "$BROKER/healthz") ||
    die "broker did not answer /healthz"
  for sha in "$STATE/bundles/$ORG.sha256" "$STATE/bundles/$USER_OWNER.sha256"; do
    jq -e --arg h "sha256:$(<"$sha")" '.bundles | index($h)' <<<"$out" >/dev/null ||
      die "/healthz does not list bundle $(<"$sha"): $out"
  done
  echo "healthz ok: $out"
}

running() { [ -n "$(compose ps -q ibroker 2>/dev/null || true)" ]; }

# up [--no-smee]: one long-lived session. A second call while it runs changes nothing, because a
# restart loses every onboarded App (their names are unique, so re-onboarding needs owner clean-up).
up() {
  local services=(fakes ibroker smeefwd)
  [ "${1:-}" = "--no-smee" ] && services=(fakes ibroker)
  need docker; need jq; need perl; need go
  if running; then echo "broker already running; \`down\` first only if you accept losing the onboarded Apps"; return 0; fi
  certs
  bundle
  local smee=${SMEE_URL:-}
  [ -z "$smee" ] && [ -f "$STATE/smee_url" ] && smee=$(<"$STATE/smee_url")
  # With --no-smee the forwarder never starts, so the value only has to be a valid URL.
  [ "${1:-}" = "--no-smee" ] && smee=${smee:-https://smee.io/selftest-never-connected}
  [ -n "$smee" ] || die "no smee channel: run lib.sh smee-new (or set SMEE_URL)"
  export SMEE_URL=$smee
  config
  compose up -d --build --wait --wait-timeout 300 "${services[@]}"
  wait_healthz
}

down() {
  compose down -v --remove-orphans
  echo "broker stopped: its in-memory Apps, keys and audit are gone. Delete the Apps it created (RUNBOOK, Reset)." >&2
}

# shellcheck disable=SC2120
# audit [audit_id]: broker audit lines (one JSON object per line on stderr).
audit() {
  compose logs --no-log-prefix --no-color ibroker 2>&1 | { grep '^{' || true; } |
    if [ -n "${1:-}" ]; then jq -c --arg id "$1" 'select(.ID == $id)'; else cat; fi
}

# audit_has <role> <rotate: true|false> [owner id]: the broker audited an accepted onboarding result (the agent's report, verified by the broker) for the role (and owner).
audit_has() {
  audit | jq -e -s --arg r "$1" --argjson rot "$2" --argjson o "${3:-0}" \
    'any(.[]; .Kind == "onboarding" and .Decision == "allow" and .Role == $r and .Detail.event == "result" and ((.Detail.rotate // false) == $rot) and ($o == 0 or .OwnerID == $o))' \
    >/dev/null
}

# app_id_of <role> <rotate> [owner id]: App ID of the latest accepted result (for the owner).
app_id_of() {
  audit | jq -s -r --arg r "$1" --argjson rot "$2" --argjson o "${3:-0}" \
    '[.[] | select(.Kind == "onboarding" and .Decision == "allow" and .Role == $r and .Detail.event == "result" and ((.Detail.rotate // false) == $rot) and ($o == 0 or .OwnerID == $o))] | last | .Detail.app_id // empty'
}

# need_role <role>...: spikes that need an App fail with the onboarding step instead of minting
# against an empty broker (a broker restart loses every App).
need_role() {
  local r
  for r in "$@"; do
    audit_has "$r" false || die "role $r is not onboarded in this broker session. Run: test/spikes/phase2/lib.sh onboard $r (owner click, see RUNBOOK)"
  done
}

# onboard <role> [rotate|promote] [login]: asks the broker for the one-time App creation URL with
# fake-OIDC claims that satisfy the owner's onboarding anchor, shows it in the cmux browser, then
# waits for the audited result. The owner clicks "Create GitHub App"; GitHub then redirects the
# browser to the onboarding agent from owner.yaml, which imports the key; the owner installs the App.
onboard() {
  local role=$1 mode=${2:-start} login=${3:-$ORG} oid pid body jq_rot=false
  oid=$(uid "$login")
  pid=$(rid identity-broker-policy)
  local cl tok
  cl=$(jq -c -n --argjson o "$oid" --argjson p "$pid" --arg w "$login/identity-broker-policy/.github/workflows/onboard.yml@refs/heads/main" --arg l "$login" \
    '{repository: ($l + "/identity-broker-policy"), repository_id: $p, repository_owner_id: $o, ref: "refs/heads/main", ref_protected: true,
      job_workflow_ref: $w, event_name: "workflow_dispatch", runner_environment: "github-hosted", actor: "aydabd", actor_id: 88633794}')
  tok=$(printf '%s' "$cl" | sign)
  case $mode in
    start) body=$(jq -c -n --arg r "$role" '{role: $r}') ;;
    rotate) body=$(jq -c -n --arg r "$role" '{role: $r, rotate: true}'); jq_rot=true ;;
    promote) body=$(jq -c -n --arg r "$role" '{role: $r, promote: true}') ;;
    *) die "onboard: mode must be start, rotate or promote" ;;
  esac
  local out status
  # Secrets go through a pipe: bash 3.2 writes here-strings to $TMPDIR.
  out=$(printf 'Authorization: Bearer %s\n' "$tok" |
    curl -sS -w '\n%{http_code}' -X POST -H 'Content-Type: application/json' -H @- --data-binary "$body" "$BROKER/v1/apps/onboarding")
  status=${out##*$'\n'}
  out=${out%$'\n'*}
  [ "$status" = 200 ] || die "onboarding $mode $role: HTTP $status $out"
  if [ "$mode" = promote ]; then echo "promoted: $out"; return 0; fi
  local url slug
  url=$(jq -r .url <<<"$out")
  slug=$login-$role
  [ "$jq_rot" = true ] && slug=$slug-2
  local agent_url
  agent_url=$(sed -n 's/^  url: *//p' "$LIB_DIR/policy/$login/owner.yaml" | head -n 1)
  echo "1. Create the App: $url"
  echo "   GitHub then redirects the browser to the onboarding agent: ${agent_url:-<onboarding_agent.url of owner.yaml>}/callback?code=...&state=..."
  echo "   The agent claims the state, imports the key and shows \"Outcome: imported\"."
  echo "2. Install it (all spike repositories): https://github.com/apps/$slug/installations/new/permissions?target_id=$oid"
  muximate cmux-browser-open "$url" || echo "(browser open failed; open the URL above yourself)"
  local deadline=$((SECONDS + 600))
  until audit_has "$role" "$jq_rot" "$oid"; do
    [ $SECONDS -lt $deadline ] || die "no accepted result for $role within 10 minutes"
    pace
  done
  echo "result accepted for $role (rotate=$jq_rot), App ID $(app_id_of "$role" "$jq_rot" "$oid")"
}

# --- fake OIDC claims, sign, mint, revoke -----------------------------------------------------

# claims <role> [repo]: claims JSON that the rendered policy allows for the role, with spike-a
# (or repo) as the calling repository. Merge changes with jq: claims reader | jq '.ref_protected=false'.
claims() {
  local role=$1 repo=${2:-$SPIKE_A} owner_id
  owner_id=$(uid "$ORG")
  local common
  common=$(jq -n --argjson o "$owner_id" --arg org "$ORG" '{
    repository_owner_id: $o, event_name: "push", ref: "refs/heads/main", ref_protected: true,
    runner_environment: "github-hosted", actor: "aydabd", actor_id: 88633794, sha: "0000000000000000000000000000000000000000",
    run_id: "1", run_attempt: "1"}')
  local over
  case $role in
    pr-author)
      over=$(jq -n --argjson id "$(rid identity-broker-policy)" --arg w "$ORG/identity-broker-policy/.github/workflows/pr-author.yml@refs/heads/main" \
        '{repository: "'"$ORG"'/identity-broker-policy", repository_id: $id, event_name: "workflow_dispatch", job_workflow_ref: $w}') ;;
    reader | deps-approve | deps-merge)
      over=$(jq -n --arg r "$ORG/$repo" --argjson id "$(rid "$repo")" '{repository: $r, repository_id: $id}') ;;
    governance)
      over=$(jq -n --arg r "$ORG/$repo" --argjson id "$(rid "$repo")" --arg w "$ORG/shared-workflows/.github/workflows/pr-policy.yml@refs/heads/main" \
        '{repository: $r, repository_id: $id, event_name: "pull_request", ref: "refs/pull/1/merge", ref_protected: false, job_workflow_ref: $w}') ;;
    org-admin)
      over=$(jq -n --argjson id "$(rid org-config)" --arg w "$ORG/shared-workflows/.github/workflows/org-config-apply.yml@refs/heads/main" \
        '{repository: "'"$ORG"'/org-config", repository_id: $id, event_name: "workflow_dispatch", environment: "org-config", job_workflow_ref: $w}') ;;
    deploy-gate)
      over=$(jq -n --arg r "$ORG/$repo" --argjson id "$(rid "$repo")" '{repository: $r, repository_id: $id, environment: "gcp-dev"}') ;;
    *) die "claims: no claim set for role $role" ;;
  esac
  jq -c -n --argjson a "$common" --argjson b "$over" '$a + $b'
}

# sign <claims.json|->: a fake-issuer OIDC token for the claims, with iss, aud, jti and times added.
sign() {
  local f=${1:--} now
  now=$(date +%s)
  cat "$f" | jq -c --arg iss "$ISSUER" --arg aud "$AUDIENCE" --argjson now "$now" --arg jti "$(openssl rand -hex 16)" \
    '{claims: ({iss: $iss, aud: $aud, jti: $jti, iat: $now, nbf: $now, exp: ($now + 300)} + .)}' |
    curl -fsS -X POST -H 'Content-Type: application/json' --data-binary @- "$CONTROL/control/oidc/sign" | jq -r .token
}

# mint <role> <claims.json|-> [request.json]: POST /v1/tokens. Prints audit_id, repositories and
# permissions only. The token stays in $TOKEN. Call it directly, not in a subshell or a pipe.
# STATUS and BODY hold the answer; the return code is 0 only on 200.
mint() {
  local role=$1 cf=${2:--} rf=${3:-} oidc req
  oidc=$(sign "$cf")
  if [ -n "$rf" ]; then
    req=$(jq -c --arg r "$role" '. + {role: $r}' "$rf")
  else
    req=$(jq -c -n --arg r "$role" '{role: $r}')
  fi
  local out
  out=$(printf 'Authorization: Bearer %s\n' "$oidc" |
    curl -sS -w '\n%{http_code}' -X POST -H 'Content-Type: application/json' -H @- --data-binary "$req" "$BROKER/v1/tokens") ||
    die "broker unreachable"
  STATUS=${out##*$'\n'}
  BODY=${out%$'\n'*}
  TOKEN=""
  if [ "$STATUS" = 200 ]; then
    TOKEN=$(printf '%s' "$BODY" | jq -r .token)
    BODY=$(printf '%s' "$BODY" | jq -c 'del(.token)')
    jq -c '{audit_id, repositories, permissions}' <<<"$BODY"
    return 0
  fi
  jq -c '{status: '"$STATUS"', reason, audit_id}' <<<"$BODY"
  return 1
}

# gh_call <method> <path> [json-body]: call the GitHub API with $TOKEN. The header goes through
# stdin, so the token is never in the process list. Sets STATUS and BODY.
gh_call() {
  local method=$1 path=$2 data=${3:-} out
  [ -n "$TOKEN" ] || die "gh_call: no token; mint first"
  local args=(-sS -w '\n%{http_code}' -X "$method" -H 'Accept: application/vnd.github+json' -H 'X-GitHub-Api-Version: 2022-11-28' -H @-)
  [ -n "$data" ] && args+=(-H 'Content-Type: application/json' --data-binary "$data")
  out=$(printf 'Authorization: Bearer %s\n' "$TOKEN" | curl "${args[@]}" "https://api.github.com$path") || die "GitHub unreachable"
  STATUS=${out##*$'\n'}
  BODY=${out%$'\n'*}
}

# revoke: DELETE /installation/token with $TOKEN (204 expected).
revoke() { gh_call DELETE /installation/token; echo "revoke: $STATUS"; }

# now_ms: wall clock in milliseconds (macOS date has no %N).
now_ms() { perl -MTime::HiRes=time -e 'printf "%d\n", time*1000'; }

# --- spike repositories (R6) -----------------------------------------------------------------

seed_file() { # seed_file <repo> <branch> <path> <local file>
  local repo=$1 branch=$2 path=$3 src=$4 sha
  sha=$(gh api "repos/$ORG/$repo/contents/$path?ref=$branch" --jq .sha 2>/dev/null || true)
  gh api -X PUT "repos/$ORG/$repo/contents/$path" -f message="chore: seed $path" -f branch="$branch" \
    -f content="$(base64 <"$src" | tr -d '\n')" ${sha:+-f sha="$sha"} >/dev/null
}

# repos: create ibroker-spike-a/-b (public, R6: the agent token cannot delete repositories) if
# missing, then reset them: branches, tags, rulesets, environments and open PRs go; the seed
# workflows are rewritten on main.
repos() {
  need gh
  local repo
  for repo in "$SPIKE_A" "$SPIKE_B"; do
    if ! gh api "repos/$ORG/$repo" >/dev/null 2>&1; then
      gh api -X POST "orgs/$ORG/repos" -f name="$repo" -f visibility=public -F auto_init=true \
        -f description="identity-broker Phase 2 spike repository (reset by script)" >/dev/null
    fi
    gh api -X PATCH "repos/$ORG/$repo" -F allow_auto_merge=true -F allow_squash_merge=true -F delete_branch_on_merge=true >/dev/null
    local n b t id e list
    list=$(gh api "repos/$ORG/$repo/pulls?state=open" --jq '.[].number')
    for n in $list; do
      gh api -X PATCH "repos/$ORG/$repo/pulls/$n" -f state=closed >/dev/null
    done
    ruleset_clear "$repo"
    list=$(gh api "repos/$ORG/$repo/environments" --jq '.environments[]?.name')
    for e in $list; do
      gh api -X DELETE "repos/$ORG/$repo/environments/$e" >/dev/null
    done
    list=$(gh api "repos/$ORG/$repo/branches" --paginate --jq '.[].name' | { grep -vx main || true; })
    for b in $list; do
      gh api -X DELETE "repos/$ORG/$repo/git/refs/heads/$b" >/dev/null
    done
    list=$(gh api "repos/$ORG/$repo/tags" --paginate --jq '.[].name')
    for t in $list; do
      gh api -X DELETE "repos/$ORG/$repo/git/refs/tags/$t" >/dev/null
    done
  done
  local f
  for f in "$LIB_DIR/seed/$SPIKE_A"/.github/workflows/*.yml; do
    seed_file "$SPIKE_A" main ".github/workflows/$(basename "$f")" "$f"
  done
  for f in "$LIB_DIR/seed/$SPIKE_B"/.github/workflows/*.yml; do
    seed_file "$SPIKE_B" main ".github/workflows/$(basename "$f")" "$f"
  done
  echo "spike repositories ready: $ORG/$SPIKE_A, $ORG/$SPIKE_B"
}

# ruleset_clear <repo>: remove every ruleset of the repository.
ruleset_clear() {
  local id ids
  ids=$(gh api "repos/$ORG/$1/rulesets?includes_parents=false" --jq '.[] | select(.source_type == "Repository") | .id')
  for id in $ids; do
    gh api -X DELETE "repos/$ORG/$1/rulesets/$id" >/dev/null
  done
}

# ruleset_put <repo> <json>: create a ruleset; prints its ID.
ruleset_put() {
  gh api -X POST "repos/$ORG/$1/rulesets" --input - <<<"$2" --jq .id
}

# open_pr <repo> <branch> <title>: branch from main with one file, open a PR as the owner; prints "<number> <head sha>".
open_pr() {
  local repo=$1 branch=$2 title=$3 base sha n
  base=$(gh api "repos/$ORG/$repo/git/ref/heads/main" --jq .object.sha)
  gh api -X POST "repos/$ORG/$repo/git/refs" -f ref="refs/heads/$branch" -f sha="$base" >/dev/null
  gh api -X PUT "repos/$ORG/$repo/contents/spike/$branch.txt" -f message="test: $branch" -f branch="$branch" \
    -f content="$(printf '%s\n' "$branch" | base64)" >/dev/null
  n=$(gh api -X POST "repos/$ORG/$repo/pulls" -f title="$title" -f head="$branch" -f base=main -f body="Phase 2 spike." --jq .number)
  sha=$(gh api "repos/$ORG/$repo/pulls/$n" --jq .head.sha)
  echo "$n $sha"
}

# --- result files -----------------------------------------------------------------------------

SP_N="" SP_OUT="" SP_SETUP="" SP_TITLE="" SP_ROWS=() SP_DONE=0

# sp_begin <n> <title> <setup>: results go to test/spikes/SP-<n>.md when sp_end runs.
sp_begin() {
  SP_N=$1 SP_TITLE=$2 SP_SETUP=$3 SP_ROWS=() SP_DONE=0
  SP_OUT=${SPIKE_RESULTS_DIR:-$ROOT/test/spikes}/SP-$SP_N.md
  # SP_KEEP=1 keeps the rows of an earlier run: SP-16 is run in three parts.
  if [ "${SP_KEEP:-}" = 1 ] && [ -f "$SP_OUT" ]; then
    local line
    while IFS= read -r line; do SP_ROWS+=("$line"); done < <({ grep '^| ' "$SP_OUT" | tail -n +2 | grep -v '(not run)' || true; })
  fi
  trap sp_abort EXIT
}

# sp_row <call> <result>
sp_row() {
  SP_ROWS+=("| ${1//|/\\|} | ${2//|/\\|} |")
  echo "SP-$SP_N: $1 -> $2" >&2
}

sp_write() { # sp_write <verdict> <consequence>
  {
    echo "# SP-$SP_N: $SP_TITLE"
    echo
    echo "Date: $(date -u +%Y-%m-%d)."
    echo
    echo "## Setup"
    echo
    echo "$SP_SETUP"
    echo
    echo "## Calls and results"
    echo
    echo "| Call | Result |"
    echo "|---|---|"
    [ ${#SP_ROWS[@]} -gt 0 ] && printf '%s\n' "${SP_ROWS[@]}"
    echo
    echo "## Verdict"
    echo
    echo "$1"
    echo
    echo "## Consequence for the spec"
    echo
    echo "$2"
  } >"$SP_OUT"
}

# sp_end <PASS|FAIL|PARTIAL> <consequence>
sp_end() {
  sp_write "$1" "$2"
  SP_DONE=1
  echo "SP-$SP_N: $1 (written to ${SP_OUT#"$ROOT"/})" >&2
}

# SP_CLEANUP is a command string a script sets for its temporary files; it runs on every exit.
SP_CLEANUP=""
sp_abort() {
  local rc=$?
  [ -z "$SP_CLEANUP" ] || eval "$SP_CLEANUP"
  if [ "$SP_DONE" = 0 ] && [ -n "$SP_OUT" ]; then
    sp_write "FAIL (the script stopped with exit $rc before a verdict)" "Open. Re-run after fixing the cause."
  fi
  return "$rc"
}

# --- self test (offline) ----------------------------------------------------------------------

selftest() {
  # Never touch a live session: refuse while a broker answers or its project runs.
  if curl -fsS --max-time 2 "$BROKER/healthz" >/dev/null 2>&1 || running; then
    die "a broker is running on $BROKER; selftest would clash with it. Stop it with lib.sh down first (its Apps are lost)."
  fi
  export SPIKE_PROJECT=ibroker-phase2-selftest SPIKE_CONTROL_PORT=19092
  STATE=$ROOT/bin/spikes-selftest
  SPIKE_STATE=$STATE
  export SPIKE_STATE
  CONTROL=http://127.0.0.1:$SPIKE_CONTROL_PORT
  export SPIKE_OFFLINE=1
  : "${SPIKE_ID_IDENTITY_BROKER_POLICY:=1100001}" "${SPIKE_ID_SHARED_WORKFLOWS:=1100002}" "${SPIKE_ID_REPO_TEMPLATES:=1100003}"
  : "${SPIKE_ID_ORG_CONFIG:=1100004}" "${SPIKE_ID_PLATFORM_MANIFEST:=1100005}"
  : "${SPIKE_ID_IBROKER_SPIKE_A:=1100006}" "${SPIKE_ID_IBROKER_SPIKE_B:=1100007}"
  : "${SPIKE_OWNER_ID_LENIVA_AB:=152985083}" "${SPIKE_OWNER_ID_AYDABD:=1100008}" "${SPIKE_DEPS_ID:=49699333}"
  export SPIKE_ID_IDENTITY_BROKER_POLICY SPIKE_ID_SHARED_WORKFLOWS SPIKE_ID_REPO_TEMPLATES SPIKE_ID_ORG_CONFIG \
    SPIKE_ID_PLATFORM_MANIFEST SPIKE_ID_IBROKER_SPIKE_A SPIKE_ID_IBROKER_SPIKE_B \
    SPIKE_OWNER_ID_LENIVA_AB SPIKE_OWNER_ID_AYDABD SPIKE_DEPS_ID
  export SPIKE_RESULTS_DIR=$STATE/results
  mkdir -p "$SPIKE_RESULTS_DIR"
  trap 'down || true' EXIT
  up --no-smee
  # The offline half of SP-free: signing, the policy check and the audit lookup work end to end.
  "$LIB_DIR/sp-free.sh"
  grep -qE '^(PARTIAL)' <(sed -n '/## Verdict/,/## Consequence/p' "$SPIKE_RESULTS_DIR/SP-free.md" | sed -n 3p) || { cat "$SPIKE_RESULTS_DIR/SP-free.md" >&2; die "selftest: SP-free offline part failed"; }
  echo "selftest ok"
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  cmd=${1:-}
  case $cmd in
    smee-new | bundle | up | down | repos | audit | selftest | config | certs | onboard) shift; "$cmd" "$@" ;;
    *) sed -n '2,14p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 2 ;;
  esac
fi
