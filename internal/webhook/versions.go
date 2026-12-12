// Package webhook verifies GitHub webhooks and runs the broker's own webhook jobs (SPEC §7A).
package webhook

import (
	"errors"
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/leniva-ab/identity-broker/internal/core"
)

// Bump is one dependency whose declared version changed in a pull request.
type Bump struct{ Ecosystem, Package, From, To string }

var (
	semverRe  = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
	goReqRe   = regexp.MustCompile(`^\s*(?:require\s+)?(\S+)\s+(v\S+?)(?:\s*//.*)?$`)
	goPathRe  = regexp.MustCompile(`^[a-z0-9-]+(\.[a-z0-9-]+)+(/[A-Za-z0-9._~-]+)*$`)
	npmDepRe  = regexp.MustCompile(`^\s*"([^"]+)"\s*:\s*"([^"]*)"\s*,?\s*$`)
	npmOpenRe = regexp.MustCompile(`^\s*"([^"]+)"\s*:\s*\{\s*$`)
	npmEndRe  = regexp.MustCompile(`^\s*\},?\s*$`)
	npmNameRe = regexp.MustCompile(`^(@[a-z0-9~][a-z0-9._~-]*/)?[a-z0-9~][a-z0-9._~-]*$`)
	npmVerRe  = regexp.MustCompile(`^v?[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.+-]+)?$`)
)

var npmDepSections = map[string]bool{
	"dependencies": true, "devDependencies": true, "peerDependencies": true, "optionalDependencies": true,
}

// IsPatchOrMinor is true only for a stable upgrade within one major version. A 0.y minor
// change is breaking by semver convention, so it is not minor.
func IsPatchOrMinor(from, to string) bool {
	f, ok1 := parseSemver(from)
	t, ok2 := parseSemver(to)
	if !ok1 || !ok2 || f[0] != t[0] {
		return false
	}
	if f[0] == 0 && f[1] != t[1] {
		return false
	}
	return t[1] > f[1] || (t[1] == f[1] && t[2] > f[2])
}

// parseSemver accepts MAJOR.MINOR.PATCH with an optional v and build metadata; any
// pre-release (including a Go pseudo-version) is rejected.
func parseSemver(v string) ([3]uint64, bool) {
	v = strings.TrimPrefix(v, "v")
	v, _, _ = strings.Cut(v, "+")
	m := semverRe.FindStringSubmatch(v)
	if m == nil {
		return [3]uint64{}, false
	}
	var out [3]uint64
	for i := range out {
		n, err := strconv.ParseUint(m[i+1], 10, 32)
		if err != nil {
			return [3]uint64{}, false
		}
		out[i] = n
	}
	return out, true
}

// ParseBumps reads the dependency changes of a pull request's files. Any file other than
// a manifest or lock file, and any manifest change that is not a plain version bump, is an error.
func ParseBumps(files []core.PRFile) ([]Bump, error) {
	var out []Bump
	for _, f := range files {
		var bumps []Bump
		var err error
		switch path.Base(f.Filename) {
		case "go.sum", "package-lock.json":
			continue
		case "go.mod":
			bumps, err = parseGoMod(f.Patch)
		case "package.json":
			bumps, err = parsePackageJSON(f.Patch)
		default:
			return nil, fmt.Errorf("%s is not a dependency file", f.Filename)
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f.Filename, err)
		}
		out = append(out, bumps...)
	}
	if len(out) == 0 {
		return nil, errors.New("no dependency bump")
	}
	return out, nil
}

type change struct{ from, to []string }

// pairBumps turns removed and added versions per package into bumps, in first-seen order.
func pairBumps(eco string, order []string, m map[string]*change) ([]Bump, error) {
	var out []Bump
	for _, name := range order {
		c := m[name]
		if len(c.from) == 0 || len(c.from) != len(c.to) {
			return nil, fmt.Errorf("%s is added, removed or unpaired", name)
		}
		for i := range c.from {
			out = append(out, Bump{Ecosystem: eco, Package: name, From: c.from[i], To: c.to[i]})
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no dependency bump")
	}
	return out, nil
}

func record(m map[string]*change, order *[]string, name, version string, added bool) {
	c := m[name]
	if c == nil {
		c = &change{}
		m[name] = c
		*order = append(*order, name)
	}
	if added {
		c.to = append(c.to, version)
	} else {
		c.from = append(c.from, version)
	}
}

func parseGoMod(patch string) ([]Bump, error) {
	m := map[string]*change{}
	var order []string
	for _, line := range strings.Split(patch, "\n") {
		if line == "" || (line[0] != '+' && line[0] != '-') {
			continue
		}
		added, body := line[0] == '+', line[1:]
		switch strings.TrimSpace(body) {
		case "", "require (", ")":
			continue
		}
		r := goReqRe.FindStringSubmatch(body)
		if r == nil || !goPathRe.MatchString(strings.ToLower(r[1])) {
			return nil, fmt.Errorf("unsupported go.mod change %q", strings.TrimSpace(body))
		}
		record(m, &order, r[1], r[2], added)
	}
	return pairBumps("go", order, m)
}

func parsePackageJSON(patch string) ([]Bump, error) {
	m := map[string]*change{}
	var order []string
	section := ""
	for _, line := range strings.Split(patch, "\n") {
		if line == "" || strings.HasPrefix(line, "@@") || strings.HasPrefix(line, `\`) {
			continue
		}
		kind, body := line[0], line[1:]
		if kind != '+' && kind != '-' && kind != ' ' {
			return nil, errors.New("malformed patch")
		}
		if o := npmOpenRe.FindStringSubmatch(body); o != nil {
			section = o[1]
			continue
		}
		if npmEndRe.MatchString(body) {
			section = ""
			continue
		}
		if kind == ' ' {
			continue
		}
		d := npmDepRe.FindStringSubmatch(body)
		if d == nil {
			if strings.TrimSpace(body) == "" {
				continue
			}
			return nil, fmt.Errorf("unsupported package.json change %q", strings.TrimSpace(body))
		}
		if (section != "" && !npmDepSections[section]) || !npmNameRe.MatchString(d[1]) || !npmVerRe.MatchString(strings.TrimLeft(d[2], "^~=")) {
			return nil, fmt.Errorf("%s: not a plain version range", d[1])
		}
		record(m, &order, d[1], d[2], kind == '+')
	}
	// Ranges are compared by their version only, so the operator must not change.
	for _, c := range m {
		for i := range c.from {
			if i < len(c.to) && operator(c.from[i]) != operator(c.to[i]) {
				return nil, errors.New("range operator changed")
			}
		}
	}
	bumps, err := pairBumps("npm", order, m)
	for i := range bumps {
		bumps[i].From = strings.TrimLeft(bumps[i].From, "^~=")
		bumps[i].To = strings.TrimLeft(bumps[i].To, "^~=")
	}
	return bumps, err
}

func operator(v string) string { return v[:len(v)-len(strings.TrimLeft(v, "^~="))] }
