package policy

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/leniva-ab/identity-broker/internal/core"
)

type roleEntry struct {
	Role        string           `json:"role"`
	AppName     string           `json:"app_name"`
	Permissions core.Permissions `json:"permissions"`
	Events      []string         `json:"events"`
}

// RolesJSON lists the Apps the bundle needs, sorted by role. Map keys are sorted by
// encoding/json, so the bytes are stable.
func RolesJSON(b *Bundle) ([]byte, error) {
	roles := make([]string, 0, len(b.Manifests))
	for r := range b.Manifests {
		roles = append(roles, r)
	}
	slices.Sort(roles)
	out := struct {
		OwnerID int64       `json:"owner_id"`
		Roles   []roleEntry `json:"roles"`
	}{OwnerID: b.Owner.OwnerID, Roles: []roleEntry{}}
	for _, r := range roles {
		m := b.Manifests[r]
		perms := m.DefaultPermissions
		if perms == nil {
			perms = core.Permissions{}
		}
		events := m.DefaultEvents
		if events == nil {
			events = []string{}
		}
		out.Roles = append(out.Roles, roleEntry{Role: r, AppName: b.Owner.Login + "-" + r, Permissions: perms, Events: events})
	}
	if _, ok := b.Policies[RoleInstaller]; ok {
		// Key slots only: the installer App has no manifest and no events.
		out.Roles = append(out.Roles, roleEntry{Role: RoleInstaller, AppName: b.Owner.Login + "-" + RoleInstaller, Permissions: InstallerPermissions(), Events: []string{}})
		slices.SortFunc(out.Roles, func(a, c roleEntry) int { return strings.Compare(a.Role, c.Role) })
	}
	data, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}
