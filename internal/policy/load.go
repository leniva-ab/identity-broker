package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/leniva-ab/identity-broker/internal/core"
	"go.yaml.in/yaml/v3"
)

// Roles are the roles of SPEC §6.
var Roles = []string{
	"release", "deps-merge", "deps-approve", "pr-author", "reader",
	"org-admin", "governance", "reporter", "deploy-gate", "installer",
}

// RoleInstaller is the enterprise-owned App created by hand (SPEC §8.2): it has no manifest.
const RoleInstaller = "installer"

// installerPermissions is the fixed permission set of the installer App, in place of a manifest.
var installerPermissions = core.Permissions{
	"enterprise_organization_installations":             "write",
	"enterprise_organization_installation_repositories": "write",
}

// InstallerPermissions returns a copy of the installer App's fixed permission set.
func InstallerPermissions() core.Permissions {
	out := make(core.Permissions, len(installerPermissions))
	for k, v := range installerPermissions {
		out[k] = v
	}
	return out
}

// inBrokerRoles are decided inside the broker and never matched against OIDC claims.
var inBrokerRoles = map[string]bool{"deps-approve": true, "deps-merge": true, "deploy-gate": true}

var webhookRoles = map[string]bool{"deps-approve": true, "deploy-gate": true, "org-admin": true}

// WebhookRole reports whether the role's App receives GitHub webhooks.
func WebhookRole(role string) bool { return webhookRoles[role] }

// workflowRefRoles must pin job_workflow_ref in every rule.
var workflowRefRoles = map[string]bool{"release": true, "pr-author": true, "org-admin": true, "governance": true, "reporter": true, RoleInstaller: true}

// optionalPolicies may be absent: deps-merge acts on deps-approve's targets, and the installer
// exists only on Enterprise Cloud.
var optionalPolicies = map[string]bool{"deps-merge": true, RoleInstaller: true}

var knownMatchers = map[string]bool{
	"repository_id": true, "ref": true, "protected_ref": true, "job_workflow_ref": true,
	"job_workflow_sha": true, "workflow_ref": true, "event_name": true, "environment": true,
	"runner_environment": true, "expires_at": true,
}

var permLevel = map[string]int{"read": 1, "write": 2, "admin": 3}

func isRole(s string) bool {
	for _, r := range Roles {
		if r == s {
			return true
		}
	}
	return false
}

func decodeStrict(data []byte, v any) error {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(v); err != nil {
		if errors.Is(err, io.EOF) {
			return errors.New("empty file")
		}
		return err
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("multiple YAML documents")
		}
		return err
	}
	return nil
}

type loader struct {
	fsys    fs.FS
	entries map[string][]byte
}

func (l *loader) read(rel string) ([]byte, error) {
	b, err := fs.ReadFile(l.fsys, rel)
	if err != nil {
		return nil, err
	}
	if l.entries == nil {
		l.entries = map[string][]byte{}
	}
	l.entries[rel] = b
	return b, nil
}

func (l *loader) sha() string {
	names := make([]string, 0, len(l.entries))
	for n := range l.entries {
		names = append(names, n)
	}
	sort.Strings(names)
	h := sha256.New()
	for _, n := range names {
		fmt.Fprintf(h, "%s\x00%d\x00", n, len(l.entries[n]))
		h.Write(l.entries[n])
	}
	return hex.EncodeToString(h.Sum(nil))
}

// yamlFiles lists the .yaml files of a directory; anything else in it is an error.
func yamlFiles(fsys fs.FS, rel string) ([]string, error) {
	entries, err := fs.ReadDir(fsys, rel)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".yaml") {
			return nil, fmt.Errorf("%s/%s: only .yaml files are allowed", rel, e.Name())
		}
		out = append(out, e.Name())
	}
	return out, nil
}

// LoadDir loads and validates an owner directory (SPEC §5.3). Any problem is an error.
func LoadDir(dir string) (*Bundle, error) {
	return LoadFS(os.DirFS(dir))
}

// LoadFS loads and validates an owner bundle from a file system rooted at the owner directory.
func LoadFS(fsys fs.FS) (*Bundle, error) {
	l := &loader{fsys: fsys}
	b := &Bundle{
		Policies:  map[string]RolePolicy{},
		Manifests: map[string]Manifest{},
		Cases:     map[string][]Case{},
	}

	data, err := l.read("owner.yaml")
	if err != nil {
		return nil, fmt.Errorf("owner.yaml: %w", err)
	}
	if err := decodeStrict(data, &b.Owner); err != nil {
		return nil, fmt.Errorf("owner.yaml: %w", err)
	}
	if err := validateOwner(b.Owner); err != nil {
		return nil, fmt.Errorf("owner.yaml: %w", err)
	}

	names, err := yamlFiles(fsys, "policies")
	if err != nil {
		return nil, err
	}
	for _, n := range names {
		role := strings.TrimSuffix(n, ".yaml")
		if !isRole(role) {
			return nil, fmt.Errorf("policies/%s: unknown role %q", n, role)
		}
		data, err := l.read("policies/" + n)
		if err != nil {
			return nil, err
		}
		var p RolePolicy
		if err := decodeStrict(data, &p); err != nil {
			return nil, fmt.Errorf("policies/%s: %w", n, err)
		}
		if p.Role != role {
			return nil, fmt.Errorf("policies/%s: role %q does not match the file name", n, p.Role)
		}
		b.Policies[role] = p
	}
	for _, role := range Roles {
		if _, ok := b.Policies[role]; !ok && !optionalPolicies[role] {
			return nil, fmt.Errorf("policies/%s.yaml is missing", role)
		}
	}

	names, err = yamlFiles(fsys, "apps")
	if err != nil {
		return nil, err
	}
	for _, n := range names {
		role := strings.TrimSuffix(n, ".yaml")
		if !isRole(role) {
			return nil, fmt.Errorf("apps/%s: unknown role %q", n, role)
		}
		if role == RoleInstaller {
			return nil, fmt.Errorf("apps/%s: role installer has no manifest", n)
		}
		data, err := l.read("apps/" + n)
		if err != nil {
			return nil, err
		}
		var m Manifest
		if err := decodeStrict(data, &m); err != nil {
			return nil, fmt.Errorf("apps/%s: %w", n, err)
		}
		if err := validateManifest(role, m); err != nil {
			return nil, fmt.Errorf("apps/%s: %w", n, err)
		}
		b.Manifests[role] = m
	}
	for role := range b.Policies {
		if _, ok := b.Manifests[role]; !ok && role != RoleInstaller {
			return nil, fmt.Errorf("apps/%s.yaml: manifest is missing", role)
		}
	}

	if err := l.loadCases(b); err != nil {
		return nil, err
	}

	if _, ok := b.Policies[RoleInstaller]; ok && b.Owner.Enterprise == "" {
		return nil, errors.New("policies/installer.yaml: owner.yaml has no enterprise")
	}
	for _, role := range Roles {
		p, ok := b.Policies[role]
		if !ok {
			continue
		}
		if err := validatePolicy(role, p, b.Owner, b.Manifests[role]); err != nil {
			return nil, fmt.Errorf("policies/%s.yaml: %w", role, err)
		}
		if err := validateCases(role, p, b.Cases[role]); err != nil {
			return nil, fmt.Errorf("tests/%s: %w", role, err)
		}
	}
	b.SHA256 = l.sha()
	return b, nil
}

func (l *loader) loadCases(b *Bundle) error {
	entries, err := fs.ReadDir(l.fsys, "tests")
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	for _, e := range entries {
		role := e.Name()
		if !e.IsDir() || !isRole(role) {
			return fmt.Errorf("tests/%s: unknown role directory", role)
		}
		files, err := yamlFiles(l.fsys, "tests/"+role)
		if err != nil {
			return err
		}
		for _, f := range files {
			data, err := l.read("tests/" + role + "/" + f)
			if err != nil {
				return err
			}
			var cs []Case
			if err := decodeStrict(data, &cs); err != nil {
				return fmt.Errorf("tests/%s/%s: %w", role, f, err)
			}
			b.Cases[role] = append(b.Cases[role], cs...)
		}
	}
	return nil
}

func validateOwner(o Owner) error {
	if o.APIVersion != APIVersion {
		return fmt.Errorf("unknown apiVersion %q", o.APIVersion)
	}
	if o.Kind != "Owner" {
		return fmt.Errorf("kind must be Owner, got %q", o.Kind)
	}
	if o.OwnerID <= 0 || o.Login == "" {
		return errors.New("owner_id and login are required")
	}
	if len(o.TrustedWorkflowRepositories) == 0 {
		return errors.New("trusted_workflow_repositories must not be empty")
	}
	for _, r := range o.TrustedWorkflowRepositories {
		if r.ID <= 0 || r.Name == "" || strings.Contains(r.Name, "/") {
			return fmt.Errorf("invalid trusted workflow repository %+v", r)
		}
	}
	seenControl := map[int64]bool{}
	for _, id := range o.ControlRepositoryIDs {
		if id <= 0 || seenControl[id] {
			return fmt.Errorf("invalid or duplicate control_repository_ids entry %d", id)
		}
		seenControl[id] = true
	}
	if o.Enterprise != "" && !slugRE.MatchString(o.Enterprise) {
		return fmt.Errorf("enterprise %q must be lowercase letters, digits and hyphens", o.Enterprise)
	}
	if o.OnboardingAgent != nil {
		if err := validateAgent(*o.OnboardingAgent); err != nil {
			return fmt.Errorf("onboarding_agent.%w", err)
		}
	}
	if o.Custody != nil {
		if err := validateCustody(*o.Custody); err != nil {
			return fmt.Errorf("custody%w", err)
		}
	}
	return nil
}

var (
	slugRE    = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	keyRingRE = regexp.MustCompile(`^projects/[^/]+/locations/[^/]+/keyRings/[^/]+$`)
	localRE   = regexp.MustCompile(`^http://(127\.0\.0\.1|localhost)(:[0-9]{1,5})?$`)
)

func validateAgent(a OnboardingAgent) error {
	if a.URL == "" {
		return errors.New("url is required")
	}
	if u, err := url.Parse(a.URL); err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("url %q is not a valid URL", a.URL)
	}
	if !strings.HasPrefix(a.URL, "https://") && !localRE.MatchString(a.URL) {
		return fmt.Errorf("url %q must be https (http only for 127.0.0.1 or localhost)", a.URL)
	}
	if (a.Identity.GCPServiceAccount == "") == (a.Identity.AWSRoleARN == "") {
		return errors.New("identity must set exactly one of gcp_service_account and aws_role_arn")
	}
	return nil
}

// validateCustody returns an error that starts with a path suffix ("" or ".field: ...").
func validateCustody(c Custody) error {
	aws := c.AWSRegion != "" || c.AWSAccount != ""
	switch {
	case c.GCPKeyRing != "" && aws:
		return errors.New(": set either gcp_key_ring or aws_region and aws_account, not both")
	case c.GCPKeyRing != "":
		if !keyRingRE.MatchString(c.GCPKeyRing) {
			return fmt.Errorf(".gcp_key_ring: %q must be projects/P/locations/L/keyRings/R", c.GCPKeyRing)
		}
	case aws:
		if c.AWSRegion == "" || c.AWSAccount == "" {
			return errors.New(": aws_region and aws_account must both be set")
		}
	default:
		return errors.New(": set gcp_key_ring or aws_region and aws_account")
	}
	return nil
}

func validPerms(p core.Permissions) error {
	for name, lvl := range p {
		if name == "" || permLevel[lvl] == 0 {
			return fmt.Errorf("invalid permission level %q for %q", lvl, name)
		}
	}
	return nil
}

func validateManifest(role string, m Manifest) error {
	if m.Name == "" {
		return errors.New("name is required")
	}
	if m.Public {
		return errors.New("public must be false")
	}
	if err := validPerms(m.DefaultPermissions); err != nil {
		return err
	}
	if m.HookAttributes != nil && m.HookAttributes.Active && !webhookRoles[role] {
		return fmt.Errorf("webhook must not be active for role %s", role)
	}
	for _, e := range m.DefaultEvents {
		// GitHub delivers these to every App and rejects a manifest that subscribes to them.
		if e == "installation" || e == "installation_repositories" {
			return fmt.Errorf("default_events must not list %s: GitHub always delivers it", e)
		}
	}
	return nil
}

func validatePolicy(role string, p RolePolicy, owner Owner, m Manifest) error {
	if p.APIVersion != APIVersion {
		return fmt.Errorf("unknown apiVersion %q", p.APIVersion)
	}
	if p.Kind != "RolePolicy" {
		return fmt.Errorf("kind must be RolePolicy, got %q", p.Kind)
	}
	if len(p.Rules) == 0 {
		return errors.New("at least one rule is required")
	}
	if len(p.Freezes) > 0 && role != "deploy-gate" {
		return errors.New("freezes are only allowed for deploy-gate")
	}
	for i, f := range p.Freezes {
		if f.From.IsZero() || f.To.IsZero() || !f.From.Before(f.To) {
			return fmt.Errorf("freeze %d: from must be before to", i)
		}
		if f.Reason == "" {
			return fmt.Errorf("freeze %d: reason is required", i)
		}
	}
	seen := map[string]bool{}
	for _, r := range p.Rules {
		if r.Name == "" {
			return errors.New("rule name is required")
		}
		if seen[r.Name] {
			return fmt.Errorf("duplicate rule name %q", r.Name)
		}
		seen[r.Name] = true
		if err := validateRule(role, r, owner, m); err != nil {
			return fmt.Errorf("rule %s: %w", r.Name, err)
		}
	}
	return nil
}

func validateRule(role string, r Rule, owner Owner, m Manifest) error {
	if err := validateTargets(role, r.Targets); err != nil {
		return err
	}
	if len(r.Permissions) == 0 {
		return errors.New("permissions are required")
	}
	if err := validPerms(r.Permissions); err != nil {
		return err
	}
	ceiling, what := m.DefaultPermissions, "the app manifest"
	if role == RoleInstaller {
		ceiling, what = installerPermissions, "the installer permission set"
	}
	for name, lvl := range r.Permissions {
		if permLevel[ceiling[name]] < permLevel[lvl] {
			return fmt.Errorf("permission %s: %s exceeds %s", name, lvl, what)
		}
	}
	if role == "deploy-gate" {
		if len(r.Environments) == 0 {
			return errors.New("environments are required for deploy-gate")
		}
	} else if len(r.Environments) > 0 {
		return errors.New("environments are only allowed for deploy-gate")
	}
	return validateMatch(role, r.Match, owner)
}

func validateTargets(role string, t Targets) error {
	if t.Kind == TargetEnterprise && role != RoleInstaller {
		return errors.New("targets enterprise is only allowed for the installer role")
	}
	if role == RoleInstaller && t.Kind != TargetEnterprise {
		return errors.New("targets enterprise is required for the installer role")
	}
	switch t.Kind {
	case TargetSameRepository, TargetOwnerRepos, TargetEnterprise:
	case TargetEmptyRepository:
		if role != "org-admin" {
			return errors.New("targets empty-repository is only allowed for org-admin")
		}
	case TargetListed:
		if len(t.Repositories) == 0 {
			return errors.New("listed targets must not be empty")
		}
		ids := map[int64]bool{}
		for _, r := range t.Repositories {
			if r.ID <= 0 || r.Name == "" || ids[r.ID] {
				return fmt.Errorf("invalid or duplicate listed target %+v", r)
			}
			ids[r.ID] = true
		}
	case "":
		return errors.New("targets are required")
	default:
		return fmt.Errorf("unknown targets kind %q", t.Kind)
	}
	return nil
}

// validateInstallerMatch pins an installer rule to org-config-apply on protected main in an
// approval environment (SPEC §6).
func validateInstallerMatch(m Match, owner Owner) error {
	if want := owner.Login + "/shared-workflows/.github/workflows/org-config-apply.yml@refs/heads/main"; m.JobWorkflowRef != want {
		return fmt.Errorf("job_workflow_ref must be %s for role installer", want)
	}
	if m.RepositoryID == nil {
		return errors.New("repository_id is required for role installer")
	}
	if m.Ref != "refs/heads/main" {
		return errors.New("ref must be refs/heads/main for role installer")
	}
	if m.ProtectedRef != nil && !*m.ProtectedRef {
		return errors.New("protected_ref must not be false for role installer")
	}
	if m.Environment == "" {
		return errors.New("environment is required for role installer")
	}
	return nil
}

func validateMatch(role string, m Match, owner Owner) error {
	if role == RoleInstaller {
		if err := validateInstallerMatch(m, owner); err != nil {
			return err
		}
	}
	if inBrokerRoles[role] {
		// deploy-gate matches the deployment's repository and ref (SPEC §9); no claims exist.
		gate := role == "deploy-gate"
		if (m.RepositoryID != nil && !gate) || (m.Ref != "" && !gate) || m.ProtectedRef != nil || m.JobWorkflowRef != "" ||
			m.JobWorkflowSHA != "" || m.WorkflowRef != "" || len(m.EventName) > 0 ||
			m.Environment != "" || m.RunnerEnvironment != "" {
			return fmt.Errorf("match key not allowed for in-broker role %s", role)
		}
		return validateRepoAndRef(m)
	}
	if err := validateRepoAndRef(m); err != nil {
		return err
	}
	for _, e := range m.EventName {
		if e == "" {
			return errors.New("event_name must not contain an empty entry")
		}
	}
	if m.RunnerEnvironment != "" && m.RunnerEnvironment != "github-hosted" && m.RunnerEnvironment != "self-hosted" {
		return fmt.Errorf("unknown runner_environment %q", m.RunnerEnvironment)
	}
	if m.JobWorkflowRef == "" {
		if workflowRefRoles[role] {
			return fmt.Errorf("job_workflow_ref is required for role %s", role)
		}
		return nil
	}
	return checkWorkflowRef(m.JobWorkflowRef, owner)
}

func validateRepoAndRef(m Match) error {
	if m.RepositoryID != nil && *m.RepositoryID <= 0 {
		return errors.New("repository_id must be positive")
	}
	if m.Ref != "" {
		if !strings.HasPrefix(m.Ref, "refs/") || strings.ContainsAny(m.Ref, `?[]\`) {
			return fmt.Errorf("ref %q must start with refs/ and may only use * as wildcard", m.Ref)
		}
		if _, err := path.Match(m.Ref, ""); err != nil {
			return fmt.Errorf("ref %q: %w", m.Ref, err)
		}
	}
	return nil
}

// checkWorkflowRef enforces SPEC §5.2: a trusted workflow repository of this owner, at main.
func checkWorkflowRef(ref string, owner Owner) error {
	const suffix = "@refs/heads/main"
	if !strings.HasSuffix(ref, suffix) {
		return fmt.Errorf("job_workflow_ref %q must end with %s", ref, suffix)
	}
	body := strings.TrimSuffix(ref, suffix)
	for _, t := range owner.TrustedWorkflowRepositories {
		prefix := owner.Login + "/" + t.Name + "/"
		if !strings.HasPrefix(body, prefix) {
			continue
		}
		rest := strings.TrimPrefix(body, prefix)
		file, ok := strings.CutPrefix(rest, ".github/workflows/")
		if !ok || file == "" || strings.ContainsAny(file, "/@*?[") ||
			!(strings.HasSuffix(file, ".yml") || strings.HasSuffix(file, ".yaml")) {
			return fmt.Errorf("job_workflow_ref %q must name a file directly under .github/workflows/", ref)
		}
		return nil
	}
	return fmt.Errorf("job_workflow_ref %q is not in a trusted workflow repository of %s", ref, owner.Login)
}

func validateCases(role string, p RolePolicy, cases []Case) error {
	allow, deny := map[string]bool{}, map[string]bool{}
	rules := map[string]bool{}
	for _, r := range p.Rules {
		rules[r.Name] = true
	}
	for _, c := range cases {
		if !rules[c.Rule] {
			return fmt.Errorf("case %q references unknown rule %q", c.Name, c.Rule)
		}
		if role == "deploy-gate" {
			for _, k := range []string{"repository_id", "ref", "environment"} {
				if _, ok := c.Claims[k]; !ok {
					return fmt.Errorf("case %q: deploy-gate case needs claim %s", c.Name, k)
				}
			}
		}
		switch c.Expect {
		case "allow":
			allow[c.Rule] = true
		case "deny":
			if c.Reason == "" {
				return fmt.Errorf("case %q: deny needs a reason", c.Name)
			}
			deny[c.Rule] = true
		default:
			return fmt.Errorf("case %q: expect must be allow or deny, got %q", c.Name, c.Expect)
		}
		if c.Matcher != "" && !knownMatchers[c.Matcher] {
			return fmt.Errorf("case %q: unknown matcher %q", c.Name, c.Matcher)
		}
	}
	for _, r := range p.Rules {
		if !allow[r.Name] {
			return fmt.Errorf("rule %s has no allow case", r.Name)
		}
		if !deny[r.Name] {
			return fmt.Errorf("rule %s has no deny case", r.Name)
		}
	}
	return nil
}
