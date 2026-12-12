package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const validDir = "../../internal/policy/testdata/valid"

func exec(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := run(args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestVersionCommand(t *testing.T) {
	code, out, _ := exec("version")
	if code != 0 || out != "dev\n" {
		t.Fatalf("code=%d out=%q", code, out)
	}
}

func TestUnknownCommand(t *testing.T) {
	code, out, errs := exec("bogus")
	if code != 2 || out != "" || errs == "" {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
}

func TestPolicyUsage(t *testing.T) {
	for _, a := range [][]string{
		{"policy"}, {"policy", "bogus", "x"}, {"policy", "validate"},
		{"policy", "explain", validDir, "release"}, {"policy", "bundle", validDir},
	} {
		if code, _, errs := exec(a...); code != 2 || errs == "" {
			t.Fatalf("%v: code=%d err=%q", a, code, errs)
		}
	}
}

func TestPolicyCommands(t *testing.T) {
	tmp := t.TempDir()

	if code, _, errs := exec("policy", "validate", validDir); code != 0 {
		t.Fatalf("validate: %d %s", code, errs)
	}
	if code, out, errs := exec("policy", "test", validDir); code != 0 {
		t.Fatalf("test: %d %s %s", code, out, errs)
	}

	claims := filepath.Join(tmp, "claims.json")
	if err := os.WriteFile(claims, []byte(`{"repository_id":3000001,"ref":"refs/heads/main","event_name":"push"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, errs := exec("policy", "explain", validDir, "release", claims)
	if code != 0 || !strings.Contains(out, "rule ") {
		t.Fatalf("explain: %d %q %s", code, out, errs)
	}

	archive := filepath.Join(tmp, "out.tar.gz")
	code, out, errs = exec("policy", "bundle", validDir, archive)
	if code != 0 || !strings.HasPrefix(out, "sha256:") || len(strings.TrimSpace(out)) != len("sha256:")+64 {
		t.Fatalf("bundle: %d %q %s", code, out, errs)
	}
	if fi, err := os.Stat(archive); err != nil || fi.Size() == 0 {
		t.Fatalf("archive: %v", err)
	}

	if code, _, errs := exec("policy", "validate", filepath.Join(tmp, "missing")); code != 1 || errs == "" {
		t.Fatalf("missing dir: %d %q", code, errs)
	}
}

func TestPolicyTestReportsFailingCase(t *testing.T) {
	dir := t.TempDir()
	if err := os.CopyFS(dir, os.DirFS(validDir)); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "tests/reader/cases.yaml")
	b, _ := os.ReadFile(p)
	if err := os.WriteFile(p, []byte(strings.Replace(string(b), "matcher: runner_environment", "matcher: ref", 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, _ := exec("policy", "test", dir)
	if code != 1 || !strings.Contains(out, "FAIL reader: self-hosted runner is denied") {
		t.Fatalf("code=%d out=%q", code, out)
	}
	keep := filepath.Join(t.TempDir(), "keep.tar.gz")
	if err := os.WriteFile(keep, []byte("good bundle"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := exec("policy", "bundle", dir, keep); code != 1 {
		t.Fatalf("bundle with failing case: %d", code)
	}
	if got, _ := os.ReadFile(keep); string(got) != "good bundle" {
		t.Fatalf("existing output changed: %q", got)
	}
}

func TestFlowsLint(t *testing.T) {
	if code, out, errs := exec("flows", "lint", "../../docs/flows"); code != 0 || out != "ok\n" {
		t.Fatalf("repo flows: code=%d out=%q err=%q", code, out, errs)
	}
	if code, _, errs := exec("flows"); code != 2 || errs == "" {
		t.Fatalf("usage: code=%d err=%q", code, errs)
	}

	// The SPEC is read from next to the flow directory.
	root := t.TempDir()
	spec, err := os.ReadFile("../../docs/SPEC.md")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "SPEC.md"), spec, 0o600); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "flows")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	src := "../../internal/flows/testdata/unknown_node"
	entries, err := os.ReadDir(src)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		b, err := os.ReadFile(filepath.Join(src, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, e.Name()), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	code, _, errs := exec("flows", "lint", dir)
	if code != 1 || !strings.Contains(errs, `unknown node "nowhere"`) {
		t.Fatalf("bad flows: code=%d err=%q", code, errs)
	}
}
