# ibroker token action

Exchanges the job's OIDC token for a short-lived GitHub App installation token from an
`ibroker` broker. The token is masked, returned as the `token` output, and revoked by a post
step that always runs.

```yaml
permissions:
  id-token: write
  contents: read

steps:
  - id: ibroker
    uses: leniva-ab/identity-broker/action@<sha> # vX.Y.Z
    with:
      role: deploy
      repositories: service-a,service-b
      permissions: '{"contents":"read"}'
  - run: gh api repos/leniva-ab/service-a
    env:
      GH_TOKEN: ${{ steps.ibroker.outputs.token }}
```

| Input | Required | Default |
|---|---|---|
| `role` | yes | |
| `repositories` | no | comma-separated names |
| `permissions` | no | JSON object string |
| `broker-url` | no | `${{ vars.IBROKER_URL }}`; must be https |
| `audience` | no | `${{ vars.IBROKER_AUDIENCE }}` |

On denial the step prints `ibroker denied: <reason> (audit_id <id>)` with the non-secret OIDC
claims and fails. Network errors and HTTP 503 are retried once with a fresh OIDC token.
