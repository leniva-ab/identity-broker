// Package config loads the operator-owned deployment config (SPEC §10.1).
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"regexp"
	"strings"

	"github.com/leniva-ab/identity-broker/internal/policy"
	"go.yaml.in/yaml/v3"
)

type Config struct {
	Cloud             string        `yaml:"cloud"`
	Mode              string        `yaml:"mode"`
	Audience          string        `yaml:"audience"`
	PublicURL         string        `yaml:"public_url"`
	WebhookURL        string        `yaml:"webhook_url"`
	Owners            []OwnerConfig `yaml:"owners"`
	DisabledRoles     []string      `yaml:"disabled_roles"`
	GitHubAPI         string        `yaml:"github_api"`
	GitHubWeb         string        `yaml:"github_web"`
	OIDCIssuer        string        `yaml:"oidc_issuer"`
	JWKSURL           string        `yaml:"jwks_url"`
	DepsAuthorUserIDs []int64       `yaml:"deps_author_user_ids"`
	GCP               GCPConfig     `yaml:"gcp"`
	AWS               AWSConfig     `yaml:"aws"`
	Agent             AgentConfig   `yaml:"agent"`
}

// AgentConfig is the whole config of an onboarding agent: one owner, one broker, and the
// custody location (gcp.key_ring, or aws.region with aws_account) its key refs must lie in.
type AgentConfig struct {
	OwnerID   int64  `yaml:"owner_id"`
	BrokerURL string `yaml:"broker_url"`
	// AWSAccount is the account the agent runs in; the secret store only creates secrets there.
	AWSAccount string `yaml:"aws_account"`
	// LocalTokenURL and LocalClaims make the agent's identity token from the fake issuer's sign
	// endpoint; they are for cloud local only.
	LocalTokenURL string         `yaml:"local_token_url"`
	LocalClaims   map[string]any `yaml:"local_claims"`
}

// GCPConfig places the GCP adapters; ibroker serve checks it when cloud is gcp.
type GCPConfig struct {
	Project string `yaml:"project"`
	// KeyRing is the full path projects/P/locations/L/keyRings/R.
	KeyRing         string `yaml:"key_ring"`
	FirestorePrefix string `yaml:"firestore_prefix"`
	LogName         string `yaml:"log_name"`
}

// AWSConfig places the AWS adapters; ibroker serve checks it when cloud is aws. The KMS keys
// are found by the alias alias/<key_ref>, so they need no setting here.
type AWSConfig struct {
	Region    string `yaml:"region"`
	Table     string `yaml:"table"`
	LogGroup  string `yaml:"log_group"`
	LogStream string `yaml:"log_stream"`
	// Endpoint overrides every service endpoint; it is for emulators and needs IBROKER_ALLOW_EMULATOR=1.
	Endpoint string `yaml:"endpoint"`
}

type OwnerConfig struct {
	OwnerID            int64  `yaml:"owner_id"`
	Login              string `yaml:"login"`
	Kind               string `yaml:"kind"`
	PolicyRepositoryID int64  `yaml:"policy_repository_id"`
	BundlePath         string `yaml:"bundle_path"`
	BundleSHA256       string `yaml:"bundle_sha256"`
	Onboarding         Anchor `yaml:"onboarding"`
}

// Anchor pins who may onboard an owner: a workflow plus an environment or an actor.
type Anchor struct {
	WorkflowRef string `yaml:"workflow_ref"`
	Environment string `yaml:"environment"`
	ActorID     int64  `yaml:"actor_id"`
}

var sha256Re = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Load reads and validates the config. IBROKER_MODE overrides mode.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var c Config
	if err := dec.Decode(&c); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("config: empty file")
		}
		return nil, fmt.Errorf("config: %w", err)
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("config: multiple YAML documents")
	}
	if m := os.Getenv("IBROKER_MODE"); m != "" {
		c.Mode = m
	}
	if c.GitHubAPI == "" {
		c.GitHubAPI = "https://api.github.com"
	}
	if c.GitHubWeb == "" {
		c.GitHubWeb = "https://github.com"
	}
	if c.OIDCIssuer == "" {
		c.OIDCIssuer = "https://token.actions.githubusercontent.com"
	}
	if c.JWKSURL == "" {
		c.JWKSURL = strings.TrimRight(c.OIDCIssuer, "/") + "/.well-known/jwks"
	}
	if err := c.validate(); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	return &c, nil
}

func (c *Config) validate() error {
	switch c.Cloud {
	case "gcp", "aws", "local":
	case "":
		return errors.New("cloud is required")
	default:
		return fmt.Errorf("cloud %q must be gcp, aws or local", c.Cloud)
	}
	switch c.Mode {
	case "exchange", "onboarding":
	case "onboarding-agent":
		return c.validateAgent()
	case "combined":
		if c.Cloud != "local" {
			return errors.New("mode combined is only allowed with cloud local")
		}
	default:
		return fmt.Errorf("mode %q must be exchange, onboarding, onboarding-agent or combined", c.Mode)
	}
	if c.Agent.set() {
		return errors.New("agent is only allowed in mode onboarding-agent")
	}
	if c.Audience == "" {
		return errors.New("audience is required")
	}
	if c.Mode != "exchange" && c.PublicURL == "" {
		return fmt.Errorf("public_url is required in %s mode", c.Mode)
	}
	urls := map[string]string{
		"github_api": c.GitHubAPI, "github_web": c.GitHubWeb,
		"oidc_issuer": c.OIDCIssuer, "jwks_url": c.JWKSURL,
	}
	if c.PublicURL != "" {
		urls["public_url"] = c.PublicURL
	}
	if c.WebhookURL != "" {
		if c.Cloud != "local" {
			return errors.New("webhook_url is only allowed with cloud local")
		}
		if err := checkURL(false, c.WebhookURL); err != nil {
			return fmt.Errorf("webhook_url: %w", err)
		}
	}
	for name, u := range urls {
		if err := checkURL(c.Cloud == "local", u); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	for _, r := range c.DisabledRoles {
		if !knownRole(r) {
			return fmt.Errorf("disabled_roles: unknown role %q", r)
		}
	}
	seen := map[int64]bool{}
	for i, o := range c.Owners {
		if seen[o.OwnerID] {
			return fmt.Errorf("owners[%d]: duplicate owner_id %d", i, o.OwnerID)
		}
		seen[o.OwnerID] = true
		if err := o.validate(); err != nil {
			return fmt.Errorf("owners[%d]: %w", i, err)
		}
	}
	return nil
}

func (a AgentConfig) set() bool {
	return a.OwnerID != 0 || a.BrokerURL != "" || a.AWSAccount != "" || a.LocalTokenURL != "" || a.LocalClaims != nil
}

// validateAgent checks an onboarding agent's config: no bundle, no owners, no audience.
func (c *Config) validateAgent() error {
	a := c.Agent
	switch {
	case len(c.Owners) > 0:
		return errors.New("owners must be empty in mode onboarding-agent: the agent has no bundle")
	case a.OwnerID <= 0:
		return errors.New("agent.owner_id is required")
	case a.BrokerURL == "":
		return errors.New("agent.broker_url is required")
	}
	if err := checkURL(c.Cloud == "local", a.BrokerURL); err != nil {
		return fmt.Errorf("agent.broker_url: %w", err)
	}
	if err := checkURL(c.Cloud == "local", c.GitHubAPI); err != nil {
		return fmt.Errorf("github_api: %w", err)
	}
	if c.Cloud != "local" && (a.LocalTokenURL != "" || a.LocalClaims != nil) {
		return errors.New("agent.local_token_url and agent.local_claims are only allowed with cloud local")
	}
	switch c.Cloud {
	case "gcp":
		if c.GCP.Project == "" || c.GCP.KeyRing == "" {
			return errors.New("gcp.project and gcp.key_ring are required for an agent on gcp")
		}
	case "aws":
		if c.AWS.Region == "" {
			return errors.New("aws.region is required for an agent on aws")
		}
		if !accountRe.MatchString(a.AWSAccount) {
			return errors.New("agent.aws_account must be a 12-digit account ID")
		}
	case "local":
		if a.LocalTokenURL == "" {
			return errors.New("agent.local_token_url is required with cloud local")
		}
		if err := checkURL(true, a.LocalTokenURL); err != nil {
			return fmt.Errorf("agent.local_token_url: %w", err)
		}
	}
	return nil
}

var accountRe = regexp.MustCompile(`^[0-9]{12}$`)

func (o OwnerConfig) validate() error {
	if o.OwnerID <= 0 {
		return errors.New("owner_id is required")
	}
	if o.Kind != "organization" && o.Kind != "user" {
		return fmt.Errorf("kind %q must be organization or user", o.Kind)
	}
	if o.Login == "" {
		return errors.New("login is required")
	}
	if o.PolicyRepositoryID <= 0 {
		return errors.New("policy_repository_id is required")
	}
	if o.BundlePath == "" {
		return errors.New("bundle_path is required")
	}
	if !sha256Re.MatchString(o.BundleSHA256) {
		return errors.New("bundle_sha256 must be 64 lowercase hex characters")
	}
	if o.Onboarding.WorkflowRef == "" {
		return errors.New("onboarding.workflow_ref is required")
	}
	if o.Onboarding.Environment == "" && o.Onboarding.ActorID == 0 {
		return errors.New("onboarding needs an environment or an actor_id")
	}
	return nil
}

func knownRole(r string) bool {
	for _, k := range policy.Roles {
		if k == r {
			return true
		}
	}
	return false
}

// checkURL requires https; the local cloud also allows loopback http for tests and compose.
func checkURL(local bool, raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fmt.Errorf("invalid URL %q", raw)
	}
	if u.Scheme == "https" {
		return nil
	}
	if local && u.Scheme == "http" && (u.Hostname() == "127.0.0.1" || u.Hostname() == "localhost") {
		return nil
	}
	return fmt.Errorf("URL %q must be https", raw)
}

// RoleDisabled reports whether the operator disabled the role.
func (c *Config) RoleDisabled(role string) bool {
	for _, r := range c.DisabledRoles {
		if r == role {
			return true
		}
	}
	return false
}

// Owner returns the config of a served owner.
func (c *Config) Owner(id int64) (OwnerConfig, bool) {
	for _, o := range c.Owners {
		if o.OwnerID == id {
			return o, true
		}
	}
	return OwnerConfig{}, false
}

// KeyRef names the KMS key of an (owner, role).
func KeyRef(ownerID int64, role string) string { return fmt.Sprintf("%d-%s", ownerID, role) }

// DeployKeyRing is the deployment's default GCP key ring, empty unless the cloud is gcp.
func (c *Config) DeployKeyRing() string {
	if c.Cloud == "gcp" {
		return c.GCP.KeyRing
	}
	return ""
}

// KeyRefFor resolves the key reference of an (owner, role): the owner's custody location when
// its bundle sets one, else deployDefault (the deployment's GCP key ring), else the bare name.
func KeyRefFor(o *policy.Owner, deployDefault string, ownerID int64, role string) string {
	name := KeyRef(ownerID, role)
	if o != nil && o.Custody != nil {
		c := o.Custody
		switch {
		case c.GCPKeyRing != "":
			return c.GCPKeyRing + "/cryptoKeys/" + name
		case c.AWSRegion != "" && c.AWSAccount != "":
			return "arn:aws:kms:" + c.AWSRegion + ":" + c.AWSAccount + ":alias/" + name
		}
	}
	if deployDefault != "" {
		return deployDefault + "/cryptoKeys/" + name
	}
	return name
}

// SecretName names the webhook secret of an (owner, role).
func SecretName(ownerID int64, role string) string { return SecretNameForKey(KeyRef(ownerID, role)) }

// SecretNameForKey names the webhook secret that belongs to the App whose key sits in keyRef,
// so a rotation never overwrites the live App's secret.
// An absolute key reference yields an absolute secret in the same owner location: a GCP
// "projects/<P>/secrets/<name>-webhook" or an AWS Secrets Manager ARN.
func SecretNameForKey(keyRef string) string {
	if i := strings.Index(keyRef, "/cryptoKeys/"); strings.HasPrefix(keyRef, "projects/") && i > 0 {
		if parts := strings.SplitN(keyRef, "/", 3); len(parts) == 3 {
			return parts[0] + "/" + parts[1] + "/secrets/" + keyRef[i+len("/cryptoKeys/"):] + "-webhook"
		}
	}
	if rest, ok := strings.CutPrefix(keyRef, "arn:aws:kms:"); ok {
		if p := strings.SplitN(rest, ":", 3); len(p) == 3 && strings.HasPrefix(p[2], "alias/") {
			return "arn:aws:secretsmanager:" + p[0] + ":" + p[1] + ":secret:" + strings.TrimPrefix(p[2], "alias/") + "-webhook"
		}
	}
	return keyRef + "-webhook"
}
