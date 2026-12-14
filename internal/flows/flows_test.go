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

func TestRepoFlowsHaveText(t *testing.T) {
	fl, _, err := Load("../../docs/flows")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fl {
		for i, st := range f.Steps {
			if st.Why == "" && st.Repeat == 0 {
				t.Errorf("%s step %d (%s -> %s) has no why", f.ID, i, st.From, st.To)
			}
			if st.Gate != "" && st.Result == "fail" && (st.Guard == nil || st.Guard.Threat == "" || st.Guard.Control == "") {
				t.Errorf("%s step %d: failing gate %q needs a guard with threat and control", f.ID, i, st.Gate)
			}
		}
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
		{"scene_first_missing", `step 0 has no scene`},
		{"scene_duplicate", `duplicate scene "one"`},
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
	if len(known) != 42 || !known["A-01"] || !known["A-42"] || known["A-43"] {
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

func sceneFlow() Flow {
	f := flowOf("oidc.verify", "kms.sign", "audit.write", "store.reserve")
	f.Steps[0].Scene, f.Steps[2].Scene, f.Steps[3].Scene = "one", "two", "three"
	f.Steps[3].Trace = ""
	return f
}

func TestScenesSplit(t *testing.T) {
	sc, err := Scenes(sceneFlow())
	if err != nil || len(sc) != 3 {
		t.Fatalf("%v %d", err, len(sc))
	}
	if sc[0].Name != "one" || len(sc[0].Flow.Steps) != 2 || len(sc[1].Flow.Steps) != 1 || sc[2].Flow.ID != "x" {
		t.Fatalf("bad split: %+v", sc)
	}
	one, err := Scenes(flowOf("kms.sign"))
	if err != nil || len(one) != 1 || one[0].Name != "" {
		t.Fatalf("unmarked flow: %v %v", one, err)
	}
}

func TestCompareScene(t *testing.T) {
	f := sceneFlow()
	if err := CompareScene(f, "one", events("oidc.verify", "kms.sign")); err != nil {
		t.Fatal(err)
	}
	err := CompareScene(f, "one", events("kms.sign", "oidc.verify"))
	if err == nil || !strings.Contains(err.Error(), `scene "one"`) || !strings.Contains(err.Error(), `"x"`) ||
		!strings.Contains(err.Error(), "step index 0") {
		t.Fatalf("got %v", err)
	}
	// Scene two's step is index 0 within the scene.
	if err := CompareScene(f, "two", nil); err == nil || !strings.Contains(err.Error(), "step index 0") {
		t.Fatalf("got %v", err)
	}
	if err := CompareScene(f, "nope", nil); err == nil || !strings.Contains(err.Error(), "no scene") {
		t.Fatalf("got %v", err)
	}
}

func TestCompareEmptyScene(t *testing.T) {
	f := sceneFlow()
	if err := CompareScene(f, "three", nil); err != nil {
		t.Fatal(err)
	}
	if err := CompareScene(f, "three", events("kms.sign")); err != nil {
		t.Fatalf("foreign events are ignored: %v", err)
	}
}
