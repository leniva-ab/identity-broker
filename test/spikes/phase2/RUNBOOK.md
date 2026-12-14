# Phase 2 spikes SP-4 to SP-17

This kit runs the spikes that need real GitHub. The broker runs on the laptop in Docker with the
Phase 1 fake OIDC issuer; GitHub is real; webhooks come through a smee.io channel.

What the spikes prove: real mint, scope and revoke on real GitHub, the onboarding flow, webhooks,
rulesets and deployments. What they do not prove: real GitHub OIDC, except SP-8, which reads real
claims from a workflow.

The kit ran against real GitHub on 2026-12-14; results are in `test/spikes/SP-*.md`. It is also tested offline
(`lib.sh selftest`, `go test ./test/spikes/phase2/...`, `shellcheck`).

## Marking

- **AUTOMATED**: a script does everything with the owner's `gh` session. No click.
- **With owner, separate cmux terminal**: the owner creates an App with a browser click, or does
  one console step. Run these in a second cmux terminal next to the broker's terminal.

## Prerequisites

1. `muximate profile` prints `personal`. Show URLs with `muximate cmux-browser-open '<URL>'`, never `open`.
2. Colima is up (`export DOCKER_HOST=unix://$HOME/.colima/default/docker.sock`; `lib.sh` sets it
   when the socket exists). Stop the root compose stack first: it also publishes `127.0.0.1:8080`.
3. The owner's `gh` session is logged in with `repo`, `workflow` and `admin:org`. The agent token
   is not used: it cannot delete repositories (R6), and the scripts never delete repositories
   except `ibroker-sp14-<date>`, which the `org-admin` App deletes itself.
4. `jq`, `perl`, `curl`, `go`, `docker-compose`, and `tofu` (SP-7) are installed.
5. The repositories `leniva-ab/identity-broker-policy`, `shared-workflows`, `repo-templates`,
   `org-config` and `platform-manifest` exist. Release `v0.1.0-alpha.1` exists.
6. The scratch repository `aydabd/ibroker-spike-user` exists and is public (SP-12, user half).
   Create it once: `gh repo create aydabd/ibroker-spike-user --public --add-readme`.

All commands below run from the repository root. `L=test/spikes/phase2` and `lib.sh` is `$L/lib.sh`.

## Risk: the fake OIDC control port

`fakes` publishes a plain-HTTP control API on `127.0.0.1:19091` with no authentication. Anyone who
can reach it can sign OIDC tokens with any claims and mint tokens from the Apps onboarded in this
session. It is loopback-only and exists only while the session runs; do not forward the port, do
not run the session on a shared machine, and run `lib.sh down` when done.

## One session

The broker keeps keys, Apps and audit in memory (`cloud: local`). **`up` starts one session for
the whole RUNBOOK. No script stops it.** A restart loses every onboarded App, and App names are
unique across GitHub, so the owner would have to delete the old Apps before re-onboarding. Stop
the broker only at the end (`lib.sh down`) or on purpose (Reset).

Each `sp-<n>.sh` checks that its roles are onboarded and, if not, stops with the onboarding command.

## Order

| Step | What | Kind |
|---|---|---|
| 0 | Spike repositories, smee channel, broker up | automated |
| 1 | SP-7, SP-15, SP-free (offline part runs without GitHub: `SPIKE_OFFLINE=1`) | AUTOMATED |
| 2 | SP-8 | AUTOMATED (needs step 0 repositories) |
| 3 | Onboard `reader`, then SP-9 and SP-17 | with owner, separate cmux terminal |
| 4 | Onboard `pr-author`, `governance`, `org-admin`; SP-4, SP-6, SP-10, SP-13, SP-14, SP-16a | with owner, separate cmux terminal |
| 5 | Onboard `deploy-gate` and the user-owned `org-admin`; SP-11, SP-12, SP-16b, SP-16c | with owner, separate cmux terminal |
| 6 | SP-5 (makes and deletes its own App) | with owner, separate cmux terminal |
| 7 | Commit the `test/spikes/SP-<n>.md` results; Reset or `lib.sh down` | |

### Step 0: repositories, smee, broker

```sh
# Spike repositories (R6): created once, reset by script, never deleted. `repos` runs these
# commands for each of ibroker-spike-a and ibroker-spike-b:
#   gh api -X POST orgs/leniva-ab/repos -f name=<repo> -f visibility=public -F auto_init=true
#   gh api -X PATCH repos/leniva-ab/<repo> -F allow_auto_merge=true -F allow_squash_merge=true
#   close open PRs; delete every ruleset, environment, non-main branch and tag
#   write the seed workflows from test/spikes/phase2/seed/<repo>/ to main
test/spikes/phase2/lib.sh repos

test/spikes/phase2/lib.sh smee-new     # remembers the channel in bin/spikes/smee_url
test/spikes/phase2/lib.sh up           # certs, bundles, config, images, broker, /healthz with both bundle hashes
```

`up` renders the policy template into `test/spikes/phase2/policy/<owner>/` (gitignored) with the
real repository IDs, runs `ibroker policy test`, builds one bundle per owner and pins their hashes
in `bin/spikes/config.yaml`. Read the broker audit at any time: `lib.sh audit | jq .`.

### Step 1 and 2: automated

```sh
test/spikes/phase2/sp-7.sh      # tofu init of org-config, provider 6.13.0 from registry.opentofu.org
test/spikes/phase2/sp-15.sh     # forged dependabot[bot] commits: verified or not
test/spikes/phase2/sp-free.sh   # private repository gaps; fake-OIDC deny evidence (R1)
test/spikes/phase2/sp-8.sh      # reusable workflow claims, protected and unprotected branch
```

SP-15: if the forged commits are `verified`, deps-approve stays blocked and the T14 ruleset
fallback is required: also amend SPEC §7A and §17.3 in the same commit series.

### Step 3 and beyond: owner steps to create an App

`lib.sh onboard <role>` signs fake-OIDC claims that satisfy the owner's onboarding anchor
(workflow `identity-broker-policy/.github/workflows/onboard.yml@refs/heads/main`, actor ID
88633794), asks the broker for the one-time creation URL, opens it in the cmux browser, and waits
for the audited result. The owner then does exactly this:

1. The browser opens `http://127.0.0.1:8080/v1/apps/onboarding/<state>`. It posts the manifest to
   `https://github.com/organizations/leniva-ab/settings/apps/new?state=<state>` (for the user
   owner: `https://github.com/settings/apps/new?state=<state>`). The name is prefilled
   (`leniva-ab-<role>`). Click **Create GitHub App**.
2. GitHub redirects to the onboarding agent of `owner.yaml` (`<onboarding_agent.url>/callback?...`). The agent
   claims the state, converts the code, imports the key and its page says "Outcome: imported."
   The script prints `result accepted for <role>, App ID <id>`.
3. Install the App with the URL the script prints:
   `https://github.com/apps/leniva-ab-<role>/installations/new/permissions?target_id=<owner id>`
   (owner ID 152985083 for `leniva-ab`). Pick `leniva-ab`, **Only select repositories**, choose `ibroker-spike-a` and `ibroker-spike-b`, click **Install**.
   (For `org-admin` on SP-14 this is the "selected repos" install.)

Roles and where they are used:

| Command | App name | Used by |
|---|---|---|
| `lib.sh onboard reader` | `leniva-ab-reader` | SP-9, SP-17, SP-6, SP-16a |
| `lib.sh onboard pr-author` | `leniva-ab-pr-author` | SP-4, SP-10 |
| `lib.sh onboard governance` | `leniva-ab-governance` | SP-13 |
| `lib.sh onboard org-admin` | `leniva-ab-org-admin` | SP-14, SP-12 |
| `lib.sh onboard deploy-gate` | `leniva-ab-deploy-gate` | SP-11, SP-16b, SP-16c |
| `lib.sh onboard org-admin start aydabd` | `aydabd-org-admin` | SP-12 (user owner; install on `aydabd/ibroker-spike-user`) |

Webhook roles (`deploy-gate`, `org-admin`) deliver through the smee channel. Check smee: after the
install, GitHub sends an `installation` ping; `docker-compose -p ibroker-phase2 logs smeefwd` shows it.

### Spikes with owner

SP-9 and SP-17 first, because they create and rotate Apps.

```sh
test/spikes/phase2/lib.sh onboard reader            # owner: create + install (above)
test/spikes/phase2/sp-9.sh reader                   # conversion accepted, owner.id, metadata: read

test/spikes/phase2/sp-17.sh a                       # reader works from leniva-ab-reader
test/spikes/phase2/lib.sh onboard reader rotate     # owner: create leniva-ab-reader-2, install it
test/spikes/phase2/sp-17.sh b                       # both Apps listed; mint works from the old App
test/spikes/phase2/lib.sh onboard reader promote    # no click
test/spikes/phase2/sp-17.sh c                       # mint works from the new App

test/spikes/phase2/lib.sh onboard pr-author
test/spikes/phase2/lib.sh onboard governance
test/spikes/phase2/lib.sh onboard org-admin
test/spikes/phase2/sp-4.sh                          # one-approval ruleset, App approves
test/spikes/phase2/sp-6.sh                          # revoke latency, 30 s deadline
test/spikes/phase2/sp-10.sh                         # enablePullRequestAutoMerge SQUASH
test/spikes/phase2/sp-13.sh                         # required check bound to the governance App ID
test/spikes/phase2/sp-14.sh                         # org-admin creates and deletes ibroker-sp14-<date>
test/spikes/phase2/sp-16.sh a                       # reader with metadata: read only

test/spikes/phase2/lib.sh onboard deploy-gate
```

Owner step for deploy-gate (SP-11, SP-16b and c): `ibroker-spike-a` needs the environment `gcp-dev`
(`sp-11.sh` creates it) and the App enabled as its protection rule:
`https://github.com/leniva-ab/ibroker-spike-a/settings/environments` -> `gcp-dev` -> **Deployment
protection rules** -> tick `leniva-ab-deploy-gate` -> **Save protection rules**. Open it with
`muximate cmux-browser-open 'https://github.com/leniva-ab/ibroker-spike-a/settings/environments'`.
Run `sp-11.sh` once so the environment exists, enable the rule, then run it again. `lib.sh repos`
deletes the environments, so after every reset the owner must create `gcp-dev` again (`sp-11.sh`
does) and re-enable the protection rule by hand.

```sh
test/spikes/phase2/sp-11.sh        # deploy gcp-dev; audit approved/rejected; latency
test/spikes/phase2/lib.sh onboard org-admin start aydabd    # owner: create + install on aydabd/ibroker-spike-user
test/spikes/phase2/sp-12.sh        # events per owner kind; one owner step in the middle (installation repositories)
test/spikes/phase2/sp-16.sh b      # check-runs while a deploy waits
test/spikes/phase2/sp-16.sh c      # deploy from tag v0.0.0-sp16: deployment.ref
test/spikes/phase2/sp-5.sh         # appprobe: manifest on http://127.0.0.1:8090/, owner click, DELETE /app
```

SP-5: the script opens `http://127.0.0.1:8090/`. Click **Continue to GitHub**, then **Create GitHub
App**. appprobe holds the private key in memory only (R5), deletes the App with its own JWT and exits.

## Results

Every script writes `test/spikes/SP-<n>.md` (Date, Setup, Calls and results, Verdict PASS, FAIL or
PARTIAL, Consequence for the spec). The committed files are unfilled templates (`NOT RUN`). SP-16
and SP-17 run in parts and keep the rows of the earlier parts. Review each file before committing:
it must not contain tokens (the scripts never print them).

## If smee changes the webhook bytes (R4)

Every webhook spike (SP-11, SP-12) fails signature verification, and `lib.sh audit` shows
`webhook` records with `outcome: rejected`. `smeefwd` copies the `body` member of each smee event
byte for byte, but smee itself serializes the stored payload. The fallback is `cloudflared`; it
needs the owner's approval (N9).

## Reset and clean-up

- Reset the repositories without touching Apps: `lib.sh repos`.
- Broker restart (loses all Apps): `lib.sh down`, then delete every App it created at
  `https://github.com/organizations/leniva-ab/settings/apps` (for each: **Advanced** -> **Delete
  GitHub App**) and the `aydabd` one at `https://github.com/settings/apps`. Then `lib.sh up`.
- SP-5 leaves no broker state but the App `ibroker-sp5-probe-<date>` may survive a failed run: delete
  it at `https://github.com/organizations/leniva-ab/settings/apps` the same way.
- SP-14 leaves nothing when it passes. If the delete failed, delete `leniva-ab/ibroker-sp14-<date>` by hand (N7).
- Finish: `lib.sh down`. The Apps stay on GitHub until the owner deletes them.

## Checking the kit itself

```sh
go test ./test/spikes/phase2/...                                    # smeefwd body bytes, appprobe never writes the PEM
make lint-sh                                                        # shellcheck, pinned in mise.toml
test/spikes/phase2/lib.sh selftest                                  # offline: bundles, broker start, /healthz, SP-free part 2, then down
```

`selftest` needs `SPIKE_ID_*` overrides for repositories that do not exist yet; it sets
placeholders itself and skips every GitHub call (`SPIKE_OFFLINE=1`). It is the only path that
tears a broker down by itself. It uses its own state directory (`bin/spikes-selftest`), compose
project (`ibroker-phase2-selftest`) and control port (19092), never writes a smee channel, and
refuses to run while a session broker answers on `127.0.0.1:8080`.
