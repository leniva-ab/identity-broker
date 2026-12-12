package flows

import (
	"bufio"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/leniva-ab/identity-broker/internal/trace"
)

// kinds are the arrow kinds the player knows how to draw and colour.
var kinds = []string{"data", "event", "jwt", "token", "sig", "cred", "secret", "sealed", "deny"}

var categories = []string{"gh", "actor", "atk", "cloud", "brk"}

// traceNode maps the node a port call goes to from the trace key prefix.
var traceNode = map[string]string{
	"audit": "logs", "ghapi": "ghapi", "kms": "kms", "oidc": "oidc", "secrets": "secrets", "store": "store",
}

var testRow = regexp.MustCompile(`^\|\s*(A-\d{2})\s*\|`)

// KnownTests parses the test IDs of the SPEC §17.2 table.
func KnownTests(specPath string) (map[string]bool, error) {
	f, err := os.Open(specPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	known := map[string]bool{}
	in := false
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		switch {
		case strings.HasPrefix(line, "### 17.2"):
			in = true
		case in && strings.HasPrefix(line, "#"):
			in = false
		case in:
			if m := testRow.FindStringSubmatch(line); m != nil {
				known[m[1]] = true
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(known) == 0 {
		return nil, fmt.Errorf("%s: no test IDs found in the §17.2 table", specPath)
	}
	return known, nil
}

// Lint checks the flow files in dir against the node table, the trace keys and the
// test IDs of the SPEC at specPath. It returns every problem it finds.
func Lint(dir, specPath string) []error {
	flows, nodes, errs := scan(dir)
	known, err := KnownTests(specPath)
	if err != nil {
		return append(errs, err)
	}
	for _, id := range sortedKeys(nodes) {
		n := nodes[id]
		if n.ID == "" || n.Name.empty() || n.Badge.empty() || n.Sub.empty() {
			errs = append(errs, fmt.Errorf("node %q: id, badge, name and sub are required", id))
		}
		if !slices.Contains(categories, n.Category) {
			errs = append(errs, fmt.Errorf("node %q: unknown category %q", id, n.Category))
		}
	}
	used := map[string]bool{}
	for _, f := range flows {
		if f.Name == "" || f.Mode == "" || f.Goal == "" || len(f.Steps) == 0 {
			errs = append(errs, fmt.Errorf("flow %q: name, mode, goal and steps are required", f.ID))
		}
		if _, err := Scenes(f); err != nil && len(f.Steps) > 0 {
			errs = append(errs, err)
		}
		for i, s := range f.Steps {
			at := func(format string, a ...any) error {
				return fmt.Errorf("flow %q step %d: %s", f.ID, i, fmt.Sprintf(format, a...))
			}
			for _, id := range []string{s.From, s.To} {
				used[id] = true
				if _, ok := nodes[id]; !ok {
					errs = append(errs, at("unknown node %q", id))
				}
			}
			if s.Why == "" {
				errs = append(errs, at("why is required"))
			}
			if s.Gate != "" {
				if _, ok := f.Gates[s.Gate]; !ok {
					errs = append(errs, at("unknown gate %q", s.Gate))
				}
				if s.Result != "pass" && s.Result != "fail" {
					errs = append(errs, at("gate result must be pass or fail, got %q", s.Result))
				}
			} else {
				if !slices.Contains(kinds, s.Kind) {
					errs = append(errs, at("unknown kind %q", s.Kind))
				}
				if s.Label == "" {
					errs = append(errs, at("label is required"))
				}
				if s.From == s.To {
					errs = append(errs, at("an arrow needs two different nodes"))
				}
			}
			if s.Guard != nil {
				for _, t := range s.Guard.Tests {
					if !known[t] {
						errs = append(errs, at("unknown test %q", t))
					}
				}
			}
			if s.Trace == "" {
				if s.Repeat != 0 {
					errs = append(errs, at("repeat needs a trace key"))
				}
				continue
			}
			if !slices.Contains(trace.Keys, s.Trace) {
				errs = append(errs, at("unknown trace key %q", s.Trace))
			} else if prefix, _, _ := strings.Cut(s.Trace, "."); traceNode[prefix] != s.To {
				errs = append(errs, at("trace key %q does not match node %q", s.Trace, s.To))
			}
			if s.Repeat < 0 {
				errs = append(errs, at("repeat must not be negative"))
			}
		}
	}
	for _, id := range sortedKeys(nodes) {
		if !used[id] {
			errs = append(errs, fmt.Errorf("unused node %q", id))
		}
	}
	return errs
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
