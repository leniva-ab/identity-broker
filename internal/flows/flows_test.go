package flows

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/leniva-ab/identity-broker/internal/trace"
)

const specPath = "../../docs/SPEC.md"

func TestLintCleanRepoFlows(t *testing.T) {
	if errs := Lint("../../docs/flows", specPath); len(errs) > 0 {
		t.Fatalf("repo flows are not lint clean: %v", errs)
	}
	fl, nodes, err := Load("../../docs/flows")
	if err != nil {
		t.Fatal(err)
	}
	if len(fl) != 7 || len(nodes) == 0 {
		t.Fatalf("want 7 flows and some nodes, got %d flows %d nodes", len(fl), len(nodes))
	}
}

func TestLintFixtureIsClean(t *testing.T) {
	if errs := Lint("testdata/ok", specPath); len(errs) > 0 {
		t.Fatalf("fixture should be clean: %v", errs)
	}
}

func TestLintCatchesEachError(t *testing.T) {
	cases := []struct{ dir, want string }{
		{"unknown_node", `unknown node "nowhere"`},
		{"unused_node", `unused node "spare"`},
		{"unknown_test", `unknown test "A-99"`},
		{"unknown_trace_key", `unknown trace key "kms.explode"`},
		{"trace_node_mismatch", `trace key "store.reserve" does not match node "kms"`},
		{"unknown_kind", `unknown kind "telepathy"`},
		{"index_mismatch", `index lists "ghost"`},
		{"index_unlisted", `not listed in index.json`},
		{"duplicate_flow", `duplicate flow id "f"`},
	}
	for _, c := range cases {
		t.Run(c.dir, func(t *testing.T) {
			errs := Lint(filepath.Join("testdata", c.dir), specPath)
			var msgs []string
			for _, e := range errs {
				msgs = append(msgs, e.Error())
			}
			if !strings.Contains(strings.Join(msgs, "\n"), c.want) {
				t.Fatalf("want an error containing %q, got %q", c.want, msgs)
			}
			if c.dir != "duplicate_flow" && len(errs) != 1 {
				t.Fatalf("want exactly one error, got %q", msgs)
			}
		})
	}
}

func TestKnownTestsParsesSpecTable(t *testing.T) {
	known, err := KnownTests(specPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(known) != 33 || !known["A-01"] || !known["A-33"] || known["A-34"] {
		t.Fatalf("unexpected test IDs: %d", len(known))
	}
}

func flowOf(keys ...string) Flow {
	f := Flow{ID: "x"}
	for i, k := range keys {
		f.Steps = append(f.Steps, Step{From: "broker", To: "kms", Kind: "data", Label: "step" + string(rune('A'+i)), Trace: k})
	}
	return f
}

func events(keys ...string) []trace.Event {
	var out []trace.Event
	for _, k := range keys {
		out = append(out, trace.Event{From: "broker", Key: k})
	}
	return out
}

func TestCompareNamesFirstDiff(t *testing.T) {
	f := flowOf("oidc.verify", "store.reserve", "kms.sign", "audit.write")
	if err := Compare(f, events("oidc.verify", "store.reserve", "kms.sign", "audit.write")); err != nil {
		t.Fatalf("equal traces must match: %v", err)
	}
	err := Compare(f, events("oidc.verify", "store.reserve", "audit.write", "kms.sign"))
	if err == nil {
		t.Fatal("want a difference")
	}
	for _, want := range []string{`"x"`, "step index 2", "stepC", "kms.sign", "audit.write"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q lacks %q", err, want)
		}
	}
	short := Compare(f, events("oidc.verify", "store.reserve"))
	if short == nil || !strings.Contains(short.Error(), "step index 2") || !strings.Contains(short.Error(), "no more events") {
		t.Errorf("short trace: %v", short)
	}
	long := Compare(f, events("oidc.verify", "store.reserve", "kms.sign", "audit.write", "audit.write"))
	if long == nil || !strings.Contains(long.Error(), "end of flow") {
		t.Errorf("long trace: %v", long)
	}
}

func TestCompareRepeat(t *testing.T) {
	f := flowOf("store.get_registration", "audit.write")
	f.Steps[0].Repeat = 3
	if err := Compare(f, events("store.get_registration", "store.get_registration", "store.get_registration", "audit.write")); err != nil {
		t.Fatal(err)
	}
	if err := Compare(f, events("store.get_registration", "audit.write")); err == nil {
		t.Fatal("repeat must expand")
	}
}

func TestCompareIgnoresForeignKeys(t *testing.T) {
	f := flowOf("oidc.verify", "kms.sign")
	// ghapi.mint is not in this flow's key set, so the extra event is not a difference.
	if err := Compare(f, events("oidc.verify", "ghapi.mint", "kms.sign", "ghapi.mint")); err != nil {
		t.Fatalf("foreign keys must be ignored: %v", err)
	}
}

func TestSiteHasNoExternalDependencies(t *testing.T) {
	b, err := os.ReadFile("../../site/index.html")
	if err != nil {
		t.Fatal(err)
	}
	tag := regexp.MustCompile(`(?is)<(?:script|link|img|iframe)\b[^>]*\b(?:src|href)\s*=\s*["']?\s*(?:https?:)?//`)
	if m := tag.Find(b); m != nil {
		t.Fatalf("external resource in site/index.html: %s", m)
	}
	if regexp.MustCompile(`@import|url\(\s*["']?(?:https?:)?//`).Match(b) {
		t.Fatal("external CSS import in site/index.html")
	}
}
