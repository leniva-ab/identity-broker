package policy

import (
	"encoding/json"
	"slices"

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
	data, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}
