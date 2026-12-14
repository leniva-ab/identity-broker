package policy

import "slices"

// InstallTargets lists the repositories a role's App is installed on (SPEC §8.2): the listed
// targets of its rules, the repository_id matcher of its same-repository rules, and, for
// owner-repositories rules, ownerRepos without the control repositories. empty-repository and
// enterprise rules add nothing. A repository ID without a known name is left out, because the
// install API takes names. The result keeps first-seen order and has no duplicate IDs.
func InstallTargets(b *Bundle, role string, ownerRepos []RepoRef, control []int64) []RepoRef {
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
	for _, r := range ownerRepos {
		names[r.ID] = r.Name
	}

	var out []RepoRef
	seen := map[int64]bool{}
	add := func(r RepoRef) {
		if r.ID > 0 && r.Name != "" && !seen[r.ID] {
			seen[r.ID] = true
			out = append(out, r)
		}
	}
	for _, rule := range b.Policies[role].Rules {
		switch rule.Targets.Kind {
		case TargetListed:
			for _, r := range rule.Targets.Repositories {
				add(r)
			}
		case TargetSameRepository:
			if id := rule.Match.RepositoryID; id != nil {
				add(RepoRef{ID: *id, Name: names[*id]})
			}
		case TargetOwnerRepos:
			for _, r := range ownerRepos {
				if !slices.Contains(control, r.ID) {
					add(r)
				}
			}
		}
	}
	return out
}
