package policy

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

const templateDir = "../../templates/identity-broker-policy"

func TestTemplateLoadsAndCasesPass(t *testing.T) {
	b, err := LoadDir(templateDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Policies) != 9 || len(b.Manifests) != 9 || len(b.Cases) != 9 {
		t.Fatalf("policies=%d manifests=%d cases=%d", len(b.Policies), len(b.Manifests), len(b.Cases))
	}
	for _, r := range b.RunCases(time.Now()) {
		if !r.Pass {
			t.Errorf("%s/%s: got %s", r.Role, r.Name, r.Got)
		}
	}
}

var (
	usesLine = regexp.MustCompile(`^\s*(?:-\s+)?uses:\s*(\S+)(.*)$`)
	pinned   = regexp.MustCompile(`^[^@\s]+@[0-9a-f]{40}$`)
	verNote  = regexp.MustCompile(`^\s*#\s*(v\d|main$)`)
)

func TestTemplateWorkflowsPinned(t *testing.T) {
	files, err := filepath.Glob(filepath.Join(templateDir, ".github", "workflows", "*.yml"))
	if err != nil || len(files) != 4 {
		t.Fatalf("workflows: %v %v", files, err)
	}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(data), "\n") {
			m := usesLine.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			if !pinned.MatchString(m[1]) || !verNote.MatchString(m[2]) {
				t.Errorf("%s:%d not pinned to a SHA with a # v comment: %s", filepath.Base(f), i+1, line)
			}
		}
	}
}

func TestOptionalInstallerTemplateLoads(t *testing.T) {
	dir := copyDir(t, templateDir)
	opt := "../../templates/identity-broker-policy-optional/installer"
	for src, dst := range map[string]string{"installer.yaml": "policies/installer.yaml", "cases.yaml": "tests/installer/cases.yaml"} {
		b, err := os.ReadFile(filepath.Join(opt, src))
		if err != nil {
			t.Fatal(err)
		}
		write(t, dir, dst, string(b))
	}
	if _, err := LoadDir(dir); err == nil || !strings.Contains(err.Error(), "enterprise") {
		t.Fatalf("got %v", err)
	}
	edit(t, dir, "owner.yaml", "# enterprise: <slug>", "enterprise: example-enterprise")
	b, err := LoadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range b.RunCases(time.Now()) {
		if !r.Pass {
			t.Errorf("%s/%s: got %s", r.Role, r.Name, r.Got)
		}
	}
}
