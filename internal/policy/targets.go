package policy

import "slices"

// ControlIDs are the repositories an owner-repositories install never reaches: the policy
// repository plus the owner's control_repository_ids.
func ControlIDs(b *Bundle, policyRepositoryID int64) []int64 {
	out := slices.Clone(b.Owner.ControlRepositoryIDs)
	if policyRepositoryID > 0 && !slices.Contains(out, policyRepositoryID) {
		out = append(out, policyRepositoryID)
	}
	return out
}

// HasInstallTargets reports whether any rule of role can name a repository to install on.
func HasInstallTargets(b *Bundle, role string) bool {
	for _, rule := range b.Policies[role].Rules {
		switch rule.Targets.Kind {
		case TargetListed, TargetOwnerRepos:
			return true
		case TargetSameRepository:
			if rule.Match.RepositoryID != nil {
				return true
			}
		}
	}
	return false
}

// OwnerRepositoriesTargeted reports whether any rule of role targets owner-repositories.
func OwnerRepositoriesTargeted(b *Bundle, role string) bool {
	for _, rule := range b.Policies[role].Rules {
		if rule.Targets.Kind == TargetOwnerRepos {
			return true
		}
	}
	return false
}

// BundleNames maps repository IDs to the names the bundle gives them. They are hints: only a
// listing from GitHub says what an ID is called now.
func BundleNames(b *Bundle) map[int64]string {
	names := map[int64]string{}
	for _, r := range b.Owner.TrustedWorkflowRepositories {
		names[r.ID] = r.Name
	}
	for _, p := range b.Policies {
		for _, rule := range p.Rules {
			for _, r := range rule.Targets.Repositories {
				names[r.ID] = r.Name
			}
		}
	}
	return names
}

// InstallTargets lists the repositories a role's App is installed on (SPEC §8.2): the listed
// targets of its rules, the repository_id matcher of its same-repository rules, and, for
// owner-repositories rules, every accessible repository except the control ones. empty-repository
// and enterprise rules add nothing. Targets are decided by ID.
//
// With haveListing, accessible is GitHub's current list and gives every name; an explicit ID it
// does not contain is returned in dropped, not installed. Without a listing, the names come from
// the bundle, an ID the bundle does not name is dropped, and owner-repositories rules add nothing.
// The result keeps first-seen order and has no duplicate IDs.
func InstallTargets(b *Bundle, role string, accessible []RepoRef, haveListing bool, control []int64) (targets []RepoRef, dropped []int64) {
	hints := BundleNames(b)
	current := map[int64]string{}
	for _, r := range accessible {
		current[r.ID] = r.Name
	}
	seen := map[int64]bool{}
	add := func(r RepoRef) {
		if r.ID > 0 && !seen[r.ID] {
			seen[r.ID] = true
			targets = append(targets, r)
		}
	}
	explicit := func(id int64) {
		if seen[id] || slices.Contains(dropped, id) {
			return
		}
		name := hints[id]
		if haveListing {
			name = current[id]
		}
		if name == "" {
			dropped = append(dropped, id)
			return
		}
		add(RepoRef{ID: id, Name: name})
	}
	for _, rule := range b.Policies[role].Rules {
		switch rule.Targets.Kind {
		case TargetListed:
			for _, r := range rule.Targets.Repositories {
				explicit(r.ID)
			}
		case TargetSameRepository:
			if id := rule.Match.RepositoryID; id != nil {
				explicit(*id)
			}
		case TargetOwnerRepos:
			if !haveListing {
				continue
			}
			for _, r := range accessible {
				if !slices.Contains(control, r.ID) {
					add(r)
				}
			}
		}
	}
	return targets, dropped
}
