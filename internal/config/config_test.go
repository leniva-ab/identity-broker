package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/leniva-ab/identity-broker/internal/policy"
)

const sha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

const base = `
cloud: gcp
mode: exchange
audience: ibroker
public_url: https://broker.example.com
disabled_roles: [org-admin]
deps_author_user_ids: [49699333]
owners:
  - owner_id: 42
    login: acme
    kind: organization
    policy_repository_id: 7
    bundle_path: /bundles/acme
    bundle_sha256: ` + sha + `
    onboarding:
      workflow_ref: acme/policy/.github/workflows/onboard.yml@refs/heads/main
      environment: onboarding
`

func write(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoad(t *testing.T) {
	c, err := Load(write(t, base))
	if err != nil {
		t.Fatal(err)
	}
	if c.GitHubAPI != "https://api.github.com" || c.GitHubWeb != "https://github.com" {
		t.Errorf("defaults: %q %q", c.GitHubAPI, c.GitHubWeb)
	}
	if c.OIDCIssuer != "https://token.actions.githubusercontent.com" {
		t.Errorf("issuer %q", c.OIDCIssuer)
	}
	if c.JWKSURL != "https://token.actions.githubusercontent.com/.well-known/jwks" {
		t.Errorf("jwks %q", c.JWKSURL)
	}
	if len(c.DepsAuthorUserIDs) != 1 || c.DepsAuthorUserIDs[0] != 49699333 {
		t.Errorf("deps ids %v", c.DepsAuthorUserIDs)
	}
	if !c.RoleDisabled("org-admin") || c.RoleDisabled("release") {
		t.Error("RoleDisabled")
	}
	o, ok := c.Owner(42)
	if !ok || o.Login != "acme" || o.Onboarding.Environment != "onboarding" {
		t.Errorf("owner %+v %v", o, ok)
	}
	if _, ok := c.Owner(43); ok {
		t.Error("unexpected owner")
	}
}

func TestJWKSDefaultFollowsIssuer(t *testing.T) {
	c, err := Load(write(t, base+"oidc_issuer: https://issuer.example.com\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.JWKSURL != "https://issuer.example.com/.well-known/jwks" {
		t.Errorf("jwks %q", c.JWKSURL)
	}
}

func TestLoadLocalAllowsHTTPLoopback(t *testing.T) {
	body := strings.Replace(base, "cloud: gcp", "cloud: local", 1) +
		"github_api: http://127.0.0.1:9000\ngithub_web: http://localhost:9001\n"
	body = strings.Replace(body, "https://broker.example.com", "http://localhost:8080", 1)
	if _, err := Load(write(t, body)); err != nil {
		t.Fatal(err)
	}
}

func TestCombinedModeOnlyOnLocalCloud(t *testing.T) {
	local := strings.Replace(base, "cloud: gcp", "cloud: local", 1)
	local = strings.Replace(local, "https://broker.example.com", "http://localhost:8080", 1)
	local += "github_api: http://127.0.0.1:9000\ngithub_web: http://localhost:9001\n" +
		"oidc_issuer: http://127.0.0.1:9002\njwks_url: http://127.0.0.1:9002/jwks\n"
	c, err := Load(write(t, strings.Replace(local, "mode: exchange", "mode: combined", 1)))
	if err != nil || c.Mode != "combined" {
		t.Fatalf("local combined: %v %+v", err, c)
	}
	for _, cloud := range []string{"gcp", "aws"} {
		body := strings.Replace(base, "mode: exchange", "mode: combined", 1)
		body = strings.Replace(body, "cloud: gcp", "cloud: "+cloud, 1)
		if _, err := Load(write(t, body)); err == nil || !strings.Contains(err.Error(), "combined") {
			t.Fatalf("%s combined: %v", cloud, err)
		}
	}
	noURL := strings.Replace(strings.Replace(local, "mode: exchange", "mode: combined", 1), "public_url: http://localhost:8080\n", "", 1)
	if _, err := Load(write(t, noURL)); err == nil {
		t.Fatal("combined needs public_url")
	}
}

func TestWebhookURLLocalOnly(t *testing.T) {
	_, err := Load(write(t, base+"webhook_url: https://smee.io/x\n"))
	if err == nil || !strings.Contains(err.Error(), "webhook_url") {
		t.Fatalf("gcp webhook_url: %v", err)
	}
	local := strings.Replace(base, "cloud: gcp", "cloud: local", 1) +
		"webhook_url: https://smee.io/x\ngithub_api: http://127.0.0.1:9000\ngithub_web: http://localhost:9001\n"
	local = strings.Replace(local, "https://broker.example.com", "http://localhost:8080", 1)
	c, err := Load(write(t, local))
	if err != nil || c.WebhookURL != "https://smee.io/x" {
		t.Fatalf("local webhook_url: %v %+v", err, c)
	}
}

func TestWebhookURLMustBeHTTPS(t *testing.T) {
	local := strings.Replace(base, "cloud: gcp", "cloud: local", 1) +
		"webhook_url: http://smee.io/x\ngithub_api: http://127.0.0.1:9000\ngithub_web: http://localhost:9001\n"
	local = strings.Replace(local, "https://broker.example.com", "http://localhost:8080", 1)
	if _, err := Load(write(t, local)); err == nil || !strings.Contains(err.Error(), "webhook_url") {
		t.Fatalf("http webhook_url: %v", err)
	}
}

func TestLoadRejects(t *testing.T) {
	owner2 := `  - owner_id: 42
    login: other
    kind: user
    policy_repository_id: 8
    bundle_path: /b
    bundle_sha256: ` + sha + `
    onboarding: {workflow_ref: w, actor_id: 1}
`
	cases := map[string]string{
		"missing cloud":      strings.Replace(base, "cloud: gcp\n", "", 1),
		"bad cloud":          strings.Replace(base, "cloud: gcp", "cloud: azure", 1),
		"bad mode":           strings.Replace(base, "mode: exchange", "mode: both", 1),
		"empty audience":     strings.Replace(base, "audience: ibroker", "audience: \"\"", 1),
		"onboarding no url":  strings.Replace(strings.Replace(base, "mode: exchange", "mode: onboarding", 1), "public_url: https://broker.example.com\n", "", 1),
		"duplicate owner":    base + owner2,
		"bad kind":           strings.Replace(base, "kind: organization", "kind: team", 1),
		"no login":           strings.Replace(base, "login: acme\n", "", 1),
		"no policy repo":     strings.Replace(base, "policy_repository_id: 7\n", "", 1),
		"no bundle path":     strings.Replace(base, "bundle_path: /bundles/acme\n", "", 1),
		"short sha":          strings.Replace(base, sha, "abc", 1),
		"upper sha":          strings.Replace(base, sha, strings.ToUpper(sha), 1),
		"anchor no ref":      strings.Replace(base, "workflow_ref: acme/policy/.github/workflows/onboard.yml@refs/heads/main", "workflow_ref: \"\"", 1),
		"anchor no env":      strings.Replace(base, "environment: onboarding", "actor_id: 0", 1),
		"unknown role":       strings.Replace(base, "[org-admin]", "[nope]", 1),
		"http github_api":    base + "github_api: http://api.example.com\n",
		"http jwks":          base + "jwks_url: http://x.example.com/jwks\n",
		"http issuer":        base + "oidc_issuer: http://x.example.com\n",
		"http public_url":    strings.Replace(base, "https://broker", "http://broker", 1),
		"loopback non-local": base + "github_web: http://127.0.0.1:1\n",
		"unknown field":      base + "bogus: 1\n",
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Load(write(t, body)); err == nil {
				t.Fatal("want error")
			}
		})
	}
	t.Run("missing file", func(t *testing.T) {
		if _, err := Load(filepath.Join(t.TempDir(), "nope")); err == nil {
			t.Fatal("want error")
		}
	})
}

func TestKeyRef(t *testing.T) {
	if got := KeyRef(42, "release"); got != "42-release" {
		t.Errorf("KeyRef %q", got)
	}
	if got := SecretName(42, "deps-approve"); got != "42-deps-approve-webhook" {
		t.Errorf("SecretName %q", got)
	}
}

func TestModeEnvOverride(t *testing.T) {
	t.Setenv("IBROKER_MODE", "onboarding")
	c, err := Load(write(t, base))
	if err != nil {
		t.Fatal(err)
	}
	if c.Mode != "onboarding" {
		t.Errorf("mode %q", c.Mode)
	}
	t.Setenv("IBROKER_MODE", "bogus")
	if _, err := Load(write(t, base)); err == nil {
		t.Fatal("want error for bad override")
	}
}

func TestLoadGCPSection(t *testing.T) {
	body := strings.Replace(base, "mode: exchange", `mode: exchange
gcp:
  project: my-proj
  key_ring: projects/my-proj/locations/europe-north1/keyRings/ibroker
  firestore_prefix: ibroker_
  log_name: audit`, 1)
	c, err := Load(write(t, body))
	if err != nil {
		t.Fatal(err)
	}
	g := c.GCP
	if g.Project != "my-proj" || g.KeyRing != "projects/my-proj/locations/europe-north1/keyRings/ibroker" ||
		g.FirestorePrefix != "ibroker_" || g.LogName != "audit" {
		t.Fatalf("gcp section: %+v", g)
	}
}

func TestKeyRefForGCPOwnerRing(t *testing.T) {
	o := &policy.Owner{Custody: &policy.Custody{GCPKeyRing: "projects/o/locations/europe-north1/keyRings/own"}}
	got := KeyRefFor(o, "projects/d/locations/l/keyRings/dep", 42, "release")
	if want := "projects/o/locations/europe-north1/keyRings/own/cryptoKeys/42-release"; got != want {
		t.Errorf("got %q want %q", got, want)
	}
	if got, want := SecretNameForKey(got), "projects/o/secrets/42-release-webhook"; got != want {
		t.Errorf("secret %q want %q", got, want)
	}
}

func TestKeyRefForAWSOwnerAccount(t *testing.T) {
	o := &policy.Owner{Custody: &policy.Custody{AWSRegion: "eu-north-1", AWSAccount: "123456789012"}}
	got := KeyRefFor(o, "", 42, "release")
	if want := "arn:aws:kms:eu-north-1:123456789012:alias/42-release"; got != want {
		t.Errorf("got %q want %q", got, want)
	}
	if got, want := SecretNameForKey(got), "arn:aws:secretsmanager:eu-north-1:123456789012:secret:42-release-webhook"; got != want {
		t.Errorf("secret %q want %q", got, want)
	}
}

func TestKeyRefForDefault(t *testing.T) {
	ring := "projects/d/locations/l/keyRings/dep"
	for _, o := range []*policy.Owner{nil, {}, {Custody: &policy.Custody{}}} {
		if got, want := KeyRefFor(o, ring, 42, "release"), ring+"/cryptoKeys/42-release"; got != want {
			t.Errorf("got %q want %q", got, want)
		}
		if got := KeyRefFor(o, "", 42, "release"); got != "42-release" {
			t.Errorf("local got %q", got)
		}
	}
	if got := SecretNameForKey("42-release-next"); got != "42-release-next-webhook" {
		t.Errorf("bare secret %q", got)
	}
	if got, want := SecretNameForKey(ring+"/cryptoKeys/42-release-next"), "projects/d/secrets/42-release-next-webhook"; got != want {
		t.Errorf("rotation secret %q want %q", got, want)
	}
}

func TestDeployKeyRingOnlyForGCP(t *testing.T) {
	c := &Config{Cloud: "aws", GCP: GCPConfig{KeyRing: "projects/d/locations/l/keyRings/dep"}}
	if got := KeyRefFor(nil, c.DeployKeyRing(), 42, "release"); got != "42-release" {
		t.Errorf("aws with stray ring: %q", got)
	}
	c.Cloud = "gcp"
	if got := c.DeployKeyRing(); got != c.GCP.KeyRing {
		t.Errorf("gcp ring %q", got)
	}
}

const agentBase = `
cloud: gcp
mode: onboarding-agent
gcp:
  project: acme-proj
  key_ring: projects/acme-proj/locations/europe-north1/keyRings/ibroker
agent:
  owner_id: 42
  broker_url: https://broker.example.com
`

func TestLoadAgentMode(t *testing.T) {
	c, err := Load(write(t, agentBase))
	if err != nil {
		t.Fatal(err)
	}
	if c.Agent.OwnerID != 42 || c.Agent.BrokerURL != "https://broker.example.com" || len(c.Owners) != 0 {
		t.Errorf("agent config %+v", c.Agent)
	}
}

func TestLoadAgentModeRefusals(t *testing.T) {
	for name, tc := range map[string]struct{ body, want string }{
		"no owner":               {strings.Replace(agentBase, "owner_id: 42", "owner_id: 0", 1), "agent.owner_id"},
		"no broker url":          {strings.Replace(agentBase, "broker_url: https://broker.example.com", "broker_url: \"\"", 1), "agent.broker_url"},
		"http broker":            {strings.Replace(agentBase, "https://broker", "http://broker", 1), "broker_url"},
		"owners listed":          {agentBase + base[strings.Index(base, "owners:"):], "owners"},
		"no key ring":            {strings.Replace(agentBase, "  key_ring: projects/acme-proj/locations/europe-north1/keyRings/ibroker\n", "", 1), "gcp.key_ring"},
		"aws no account":         {"cloud: aws\nmode: onboarding-agent\naws:\n  region: eu-north-1\nagent:\n  owner_id: 42\n  broker_url: https://broker.example.com\n", "agent.aws_account"},
		"local token url on gcp": {agentBase + "  local_token_url: http://127.0.0.1:1/x\n", "local"},
	} {
		if _, err := Load(write(t, tc.body)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want %q", name, err, tc.want)
		}
	}
}

func TestAgentModeOnlyOnItsOwn(t *testing.T) {
	if _, err := Load(write(t, strings.Replace(base, "mode: exchange", "mode: exchange\nagent:\n  owner_id: 1", 1))); err == nil {
		t.Error("agent section accepted outside onboarding-agent mode")
	}
}
