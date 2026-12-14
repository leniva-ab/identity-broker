// Package app wires the services and the HTTP edge of one broker mode. The serve command
// and the end-to-end suite both build their handlers here, so tests run production wiring.
package app

import (
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"os"
	"slices"

	"github.com/leniva-ab/identity-broker/internal/agentid"
	"github.com/leniva-ab/identity-broker/internal/config"
	"github.com/leniva-ab/identity-broker/internal/core"
	"github.com/leniva-ab/identity-broker/internal/exchange"
	"github.com/leniva-ab/identity-broker/internal/onboarding"
	"github.com/leniva-ab/identity-broker/internal/policy"
	"github.com/leniva-ab/identity-broker/internal/server"
	"github.com/leniva-ab/identity-broker/internal/webhook"
)

// SlotCreator makes the empty custody key slots onboarding imports into. Only custody
// backends without provisioned keys, such as the in-memory one, need it.
type SlotCreator interface{ Create(keyRef string) }

// Adapters are the ports a broker mode runs on.
type Adapters struct {
	Verifier core.IdentityVerifier
	// Agent verifies the onboarding agent's cloud identity (onboarding mode).
	Agent   agentid.Verifier
	Custody core.KeyCustody
	Store   core.StateStore
	Audit   core.AuditLog
	SCM     core.SCM
	Secrets core.SecretStore
	// Slots is optional.
	Slots SlotCreator
	// Logger takes the operational log of every service; nil drops it.
	Logger *slog.Logger
}

// Bundles are the pinned policy bundles by owner, with their hash pins for /healthz.
type Bundles struct {
	ByOwner map[int64]*policy.Bundle
	SHAs    []string
}

// LoadBundles reads every owner's bundle and checks it against its pin. It fails on the
// first bundle that is missing, altered or invalid, so the broker never starts on one.
func LoadBundles(cfg *config.Config) (Bundles, error) {
	out := Bundles{ByOwner: map[int64]*policy.Bundle{}}
	for _, o := range cfg.Owners {
		b, err := loadBundle(o)
		if err != nil {
			return Bundles{}, fmt.Errorf("owner %d: bundle: %w", o.OwnerID, err)
		}
		out.ByOwner[o.OwnerID] = b
		out.SHAs = append(out.SHAs, "sha256:"+b.SHA256)
	}
	return out, nil
}

func loadBundle(o config.OwnerConfig) (*policy.Bundle, error) {
	f, err := os.Open(o.BundlePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return policy.LoadArchive(f, o.BundleSHA256)
}

// Build returns the router of cfg.Mode over the adapters. Mode "combined" serves the exchange
// and onboarding routes from one set of adapters.
func Build(cfg *config.Config, b Bundles, ad Adapters, version string) http.Handler {
	hs := server.Handlers{Version: version, BundleSHAs: b.SHAs, Audit: ad.Audit}
	if cfg.Mode == "onboarding" || cfg.Mode == "combined" {
		if ad.Slots != nil {
			for _, o := range cfg.Owners {
				bundle := b.ByOwner[o.OwnerID]
				// The installer App has no manifest but a key slot all the same.
				roles := slices.Collect(maps.Keys(bundle.Manifests))
				if _, ok := bundle.Policies[policy.RoleInstaller]; ok {
					roles = append(roles, policy.RoleInstaller)
				}
				for _, role := range roles {
					ref := config.KeyRefFor(&bundle.Owner, cfg.DeployKeyRing(), o.OwnerID, role)
					ad.Slots.Create(ref)
					ad.Slots.Create(ref + "-next")
				}
			}
		}
		hs.Onboarding = onboarding.New(onboarding.Deps{
			Verifier: ad.Verifier, Agent: ad.Agent, Bundles: b.ByOwner, Config: cfg, Custody: ad.Custody,
			Store: ad.Store, Audit: ad.Audit, SCM: ad.SCM, Secrets: ad.Secrets, Logger: ad.Logger,
		})
	}
	if cfg.Mode == "exchange" || cfg.Mode == "combined" {
		svc := exchange.New(exchange.Deps{
			Verifier: ad.Verifier, Bundles: b.ByOwner, Config: cfg, Custody: ad.Custody, Store: ad.Store,
			Audit: ad.Audit, SCM: ad.SCM, Logger: ad.Logger,
		})
		hs.Exchange = svc
		hs.Webhooks = webhook.New(webhook.Deps{
			Bundles: b.ByOwner, Config: cfg, Store: ad.Store, Audit: ad.Audit, Secrets: ad.Secrets,
			SCM: ad.SCM, Minter: svc, Logger: ad.Logger,
		})
	}
	return server.New(cfg.Mode, hs)
}
