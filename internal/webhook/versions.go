// Package webhook verifies GitHub webhooks and runs the broker's own webhook jobs (SPEC §7A).
package webhook

import (
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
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
	// 0.y.z releases may break on any change, so nothing under 0.0 and no 0.y minor counts.
	if f[0] == 0 && (f[1] == 0 || f[1] != t[1]) {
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

// ParseBumps reads the dependency changes of a pull request's files. Every file must be
// modified in place and be a manifest or a lock file next to a bumped manifest. Manifest
// changes must be plain version bumps; lock file changes must stay within the bumped modules
// and the npm registry. Anything else is an error.
func ParseBumps(files []core.PRFile) ([]Bump, error) {
	var out []Bump
	goDirs := map[string]map[string][]string{} // go.mod dir -> module -> old and new versions
	npmDirs := map[string][]Bump{}
	var locks []core.PRFile
	for _, f := range files {
		if f.Status != "modified" {
			return nil, fmt.Errorf("%s: status %q", f.Filename, f.Status)
		}
		// GitHub omits the patch of a large diff; an unseen change cannot be checked.
		if f.Patch == "" {
			return nil, fmt.Errorf("%s: no patch", f.Filename)
		}
		dir := path.Dir(f.Filename)
		switch path.Base(f.Filename) {
		case "go.sum", "package-lock.json":
			locks = append(locks, f)
		case "go.mod":
			bumps, err := parseGoMod(f.Patch)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", f.Filename, err)
			}
			mods := map[string][]string{}
			for _, b := range bumps {
				mods[b.Package] = append(mods[b.Package], b.From, b.To)
			}
			goDirs[dir] = mods
			out = append(out, bumps...)
		case "package.json":
			bumps, err := parsePackageJSON(f.Patch)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", f.Filename, err)
			}
			npmDirs[dir] = append(npmDirs[dir], bumps...)
			out = append(out, bumps...)
		default:
			return nil, fmt.Errorf("%s is not a dependency file", f.Filename)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no dependency bump")
	}
	for _, f := range locks {
		dir := path.Dir(f.Filename)
		var err error
		if path.Base(f.Filename) == "go.sum" {
			mods, ok := goDirs[dir]
			if !ok {
				return nil, fmt.Errorf("%s: no bumped go.mod beside it", f.Filename)
			}
			err = checkGoSum(f.Patch, mods)
		} else {
			bumped, ok := npmDirs[dir]
			if !ok {
				return nil, fmt.Errorf("%s: no bumped package.json beside it", f.Filename)
			}
			err = checkPackageLock(f.Patch, bumped)
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f.Filename, err)
		}
	}
	return out, nil
}

var (
	goSumRe     = regexp.MustCompile(`^(\S+) (v\S+?)(/go\.mod)? h1:[A-Za-z0-9+/]+={0,2}$`)
	lockKeyRe   = regexp.MustCompile(`^\s*"(version|resolved|integrity)"\s*:\s*"([^"]*)"\s*,?\s*$`)
	integrityRe = regexp.MustCompile(`^sha512-[A-Za-z0-9+/]+=*$`)
)

// checkGoSum allows only hashes of the bumped modules at their old or new version.
func checkGoSum(patch string, mods map[string][]string) error {
	for _, line := range strings.Split(patch, "\n") {
		if line == "" || (line[0] != '+' && line[0] != '-') {
			continue
		}
		m := goSumRe.FindStringSubmatch(strings.TrimSpace(line[1:]))
		if m == nil || !slices.Contains(mods[m[1]], m[2]) {
			return fmt.Errorf("unexpected go.sum change %q", strings.TrimSpace(line[1:]))
		}
	}
	return nil
}

// checkPackageLock allows only version, resolved and integrity lines, and only inside the
// entry of a package bumped in the sibling package.json, with exact values for that bump.
// The entry key must be visible in the patch's context lines.
func checkPackageLock(patch string, bumps []Bump) error {
	cur := ""
	for _, line := range strings.Split(patch, "\n") {
		if line == "" || strings.HasPrefix(line, `\`) {
			continue
		}
		if strings.HasPrefix(line, "@@") {
			cur = ""
			continue
		}
		kind, body := line[0], line[1:]
		if kind == ' ' {
			if o := npmOpenRe.FindStringSubmatch(body); o != nil {
				cur = o[1]
			} else if npmEndRe.MatchString(body) {
				cur = ""
			}
			continue
		}
		if kind != '+' && kind != '-' {
			return errors.New("malformed patch")
		}
		m := lockKeyRe.FindStringSubmatch(body)
		if m == nil {
			return fmt.Errorf("unexpected package-lock.json change %q", strings.TrimSpace(body))
		}
		name, ok := lockEntryName(cur)
		if !ok {
			return errors.New("package-lock.json: change outside a visible node_modules entry")
		}
		var versions []string
		for _, b := range bumps {
			if b.Package == name {
				versions = append(versions, map[byte]string{'-': b.From, '+': b.To}[kind])
			}
		}
		if len(versions) == 0 {
			return fmt.Errorf("package-lock.json: %s is not a bumped package", name)
		}
		good := false
		switch m[1] {
		case "version":
			good = slices.Contains(versions, m[2])
		case "integrity":
			good = integrityRe.MatchString(m[2])
		case "resolved":
			for _, v := range versions {
				base := name[strings.LastIndex(name, "/")+1:]
				good = good || m[2] == "https://registry.npmjs.org/"+name+"/-/"+base+"-"+v+".tgz"
			}
		}
		if !good {
			return fmt.Errorf("package-lock.json: bad %s value for %s", m[1], name)
		}
	}
	return nil
}

// lockEntryName returns the package name of a "node_modules/<name>" entry key, however deeply nested.
func lockEntryName(key string) (string, bool) {
	const marker = "node_modules/"
	i := strings.LastIndex(key, marker)
	if i < 0 || (i > 0 && key[i-1] != '/') {
		return "", false
	}
	name := key[i+len(marker):]
	return name, npmNameRe.MatchString(name)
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

// parsePackageJSON accepts only `"name": "<range>"` pair lines, and only inside a dependency
// section at depth 1 whose header is visible in the patch's context lines. The indentation
// pins the depth: the header sits one indent unit deep and its entries two.
func parsePackageJSON(patch string) ([]Bump, error) {
	m := map[string]*change{}
	var order []string
	var header string // indentation of the visible dependency header, "" when none
	for _, line := range strings.Split(patch, "\n") {
		if line == "" || strings.HasPrefix(line, `\`) {
			continue
		}
		if strings.HasPrefix(line, "@@") {
			header = ""
			continue
		}
		kind, body := line[0], line[1:]
		switch kind {
		case ' ':
			if o := npmOpenRe.FindStringSubmatch(body); o != nil {
				header = ""
				if ind := body[:len(body)-len(strings.TrimLeft(body, " \t"))]; npmDepSections[o[1]] && (ind == "  " || ind == "    " || ind == "\t") {
					header = ind
				}
			} else if npmEndRe.MatchString(body) {
				header = ""
			}
			continue
		case '+', '-':
		default:
			return nil, errors.New("malformed patch")
		}
		d := npmDepRe.FindStringSubmatch(body)
		if d == nil || header == "" {
			return nil, fmt.Errorf("unsupported package.json change %q", strings.TrimSpace(body))
		}
		if ind := body[:len(body)-len(strings.TrimLeft(body, " \t"))]; ind != header+header {
			return nil, fmt.Errorf("%s: not directly inside a dependency section", d[1])
		}
		if !npmNameRe.MatchString(d[1]) || !npmVerRe.MatchString(strings.TrimLeft(d[2], "^~=")) {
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
