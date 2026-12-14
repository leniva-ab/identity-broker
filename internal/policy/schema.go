// Package policy loads, validates and evaluates an owner's policy bundle.
package policy

import (
	"fmt"
	"time"

	"github.com/leniva-ab/identity-broker/internal/core"
	"go.yaml.in/yaml/v3"
)

const APIVersion = "ibroker.policy/v1"

// Targets kinds.
const (
	TargetSameRepository  = "same-repository"
	TargetListed          = "listed"
	TargetOwnerRepos      = "owner-repositories"
	TargetEmptyRepository = "empty-repository"
	// TargetEnterprise is the installer's target: the enterprise installation, not repositories.
	TargetEnterprise = "enterprise"
)

type Owner struct {
	APIVersion                  string           `yaml:"apiVersion"`
	Kind                        string           `yaml:"kind"`
	OwnerID                     int64            `yaml:"owner_id"`
	Login                       string           `yaml:"login"`
	TrustedWorkflowRepositories []RepoRef        `yaml:"trusted_workflow_repositories"`
	OnboardingAgent             *OnboardingAgent `yaml:"onboarding_agent"`
	Custody                     *Custody         `yaml:"custody"`
	Enterprise                  string           `yaml:"enterprise"`
	// ControlRepositoryIDs are the repositories no installer install of an owner-repositories
	// rule reaches (SPEC §8): org-config, deploy and the like. The policy repository is always one.
	ControlRepositoryIDs []int64 `yaml:"control_repository_ids"`
}

// OnboardingAgent is the owner's onboarding agent; exactly one identity field is set.
type OnboardingAgent struct {
	URL      string        `yaml:"url"`
	Identity AgentIdentity `yaml:"identity"`
}

type AgentIdentity struct {
	GCPServiceAccount string `yaml:"gcp_service_account"`
	AWSRoleARN        string `yaml:"aws_role_arn"`
}

// Custody locates the owner's keys: a GCP key ring, or an AWS region and account.
type Custody struct {
	GCPKeyRing string `yaml:"gcp_key_ring"`
	AWSRegion  string `yaml:"aws_region"`
	AWSAccount string `yaml:"aws_account"`
}

type RepoRef struct {
	ID   int64  `yaml:"id"`
	Name string `yaml:"name"`
}

type RolePolicy struct {
	APIVersion string   `yaml:"apiVersion"`
	Kind       string   `yaml:"kind"`
	Role       string   `yaml:"role"`
	Rules      []Rule   `yaml:"rules"`
	Freezes    []Freeze `yaml:"freezes"`
}

type Rule struct {
	Name         string           `yaml:"name"`
	Match        Match            `yaml:"match"`
	Targets      Targets          `yaml:"targets"`
	Permissions  core.Permissions `yaml:"permissions"`
	ExpiresAt    *time.Time       `yaml:"expires_at"`
	Environments []string         `yaml:"environments"`
}

type Match struct {
	RepositoryID      *int64   `yaml:"repository_id"`
	Ref               string   `yaml:"ref"`
	ProtectedRef      *bool    `yaml:"protected_ref"`
	JobWorkflowRef    string   `yaml:"job_workflow_ref"`
	JobWorkflowSHA    string   `yaml:"job_workflow_sha"`
	WorkflowRef       string   `yaml:"workflow_ref"`
	EventName         []string `yaml:"event_name"`
	Environment       string   `yaml:"environment"`
	RunnerEnvironment string   `yaml:"runner_environment"`
}

type Targets struct {
	Kind         string
	Repositories []RepoRef
}

// UnmarshalYAML accepts a kind string or a list of {id, name}, which is "listed".
func (t *Targets) UnmarshalYAML(n *yaml.Node) error {
	switch n.Kind {
	case yaml.ScalarNode:
		var s string
		if err := n.Decode(&s); err != nil {
			return err
		}
		switch s {
		case TargetSameRepository, TargetOwnerRepos, TargetEmptyRepository, TargetEnterprise:
			*t = Targets{Kind: s}
			return nil
		}
		return fmt.Errorf("line %d: unknown targets kind %q", n.Line, s)
	case yaml.SequenceNode:
		repos := make([]RepoRef, 0, len(n.Content))
		for _, item := range n.Content {
			if item.Kind != yaml.MappingNode {
				return fmt.Errorf("line %d: targets entry must be a mapping with id and name", item.Line)
			}
			// Node.Decode does not inherit KnownFields, so check keys here.
			for i := 0; i < len(item.Content); i += 2 {
				if k := item.Content[i].Value; k != "id" && k != "name" {
					return fmt.Errorf("line %d: unknown field %q in targets entry", item.Content[i].Line, k)
				}
			}
			var r RepoRef
			if err := item.Decode(&r); err != nil {
				return err
			}
			repos = append(repos, r)
		}
		*t = Targets{Kind: TargetListed, Repositories: repos}
		return nil
	}
	return fmt.Errorf("line %d: targets must be a string or a list", n.Line)
}

type Freeze struct {
	From         time.Time `yaml:"from"`
	To           time.Time `yaml:"to"`
	Reason       string    `yaml:"reason"`
	Environments []string  `yaml:"environments"`
}

// HookAttributes is the webhook part of a GitHub App manifest.
type HookAttributes struct {
	URL    string `yaml:"url"`
	Active bool   `yaml:"active"`
}

// Manifest is a GitHub App manifest; it has no apiVersion or kind.
type Manifest struct {
	Name               string           `yaml:"name"`
	URL                string           `yaml:"url"`
	RedirectURL        string           `yaml:"redirect_url"`
	Description        string           `yaml:"description"`
	DefaultPermissions core.Permissions `yaml:"default_permissions"`
	DefaultEvents      []string         `yaml:"default_events"`
	Public             bool             `yaml:"public"`
	HookAttributes     *HookAttributes  `yaml:"hook_attributes"`
}

// Case is one policy test: claims plus request against a rule, and the expected decision.
type Case struct {
	Name    string            `yaml:"name"`
	Rule    string            `yaml:"rule"`
	Claims  map[string]any    `yaml:"claims"`
	Request core.TokenRequest `yaml:"request"`
	Expect  string            `yaml:"expect"` // "allow" | "deny"
	Reason  string            `yaml:"reason"`
	Matcher string            `yaml:"matcher"`
}

// caseRequest keeps the YAML keys of a case request lowercase.
type caseRequest struct {
	Repositories []string         `yaml:"repositories"`
	Permissions  core.Permissions `yaml:"permissions"`
}

// UnmarshalYAML decodes the lowercase request keys into core.TokenRequest.
func (c *Case) UnmarshalYAML(n *yaml.Node) error {
	var raw struct {
		Name    string         `yaml:"name"`
		Rule    string         `yaml:"rule"`
		Claims  map[string]any `yaml:"claims"`
		Request caseRequest    `yaml:"request"`
		Expect  string         `yaml:"expect"`
		Reason  string         `yaml:"reason"`
		Matcher string         `yaml:"matcher"`
	}
	if n.Kind != yaml.MappingNode {
		return fmt.Errorf("line %d: case must be a mapping", n.Line)
	}
	// Node.Decode does not inherit KnownFields, so check keys here.
	allowed := map[string]bool{"name": true, "rule": true, "claims": true, "request": true, "expect": true, "reason": true, "matcher": true}
	for i := 0; i < len(n.Content); i += 2 {
		k := n.Content[i]
		if !allowed[k.Value] {
			return fmt.Errorf("line %d: unknown field %q in case", k.Line, k.Value)
		}
		if k.Value == "request" {
			v := n.Content[i+1]
			for j := 0; v.Kind == yaml.MappingNode && j < len(v.Content); j += 2 {
				if kk := v.Content[j].Value; kk != "repositories" && kk != "permissions" {
					return fmt.Errorf("line %d: unknown field %q in case request", v.Content[j].Line, kk)
				}
			}
		}
	}
	if err := n.Decode(&raw); err != nil {
		return err
	}
	*c = Case{
		Name: raw.Name, Rule: raw.Rule, Claims: raw.Claims,
		Request: core.TokenRequest{Repositories: raw.Request.Repositories, Permissions: raw.Request.Permissions},
		Expect:  raw.Expect, Reason: raw.Reason, Matcher: raw.Matcher,
	}
	return nil
}

type Bundle struct {
	Owner     Owner
	Policies  map[string]RolePolicy
	Manifests map[string]Manifest
	Cases     map[string][]Case
	SHA256    string
}
