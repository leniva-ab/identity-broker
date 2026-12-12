package flows

import (
	"fmt"
	"slices"

	"github.com/leniva-ab/identity-broker/internal/trace"
)

type expected struct {
	key  string
	step int
}

// Compare checks that the recorded port calls follow the flow's trace keys, in order.
// Events whose key no step of the flow uses are ignored: another flow's calls may share
// the recorder.
func Compare(f Flow, events []trace.Event) error {
	var want []expected
	set := map[string]bool{}
	for i, s := range f.Steps {
		if s.Trace == "" {
			continue
		}
		set[s.Trace] = true
		for range max(s.Repeat, 1) {
			want = append(want, expected{s.Trace, i})
		}
	}
	var got []string
	for _, e := range events {
		if set[e.Key] {
			got = append(got, e.Key)
		}
	}
	wantKeys := make([]string, len(want))
	for i, w := range want {
		wantKeys[i] = w.key
	}
	if slices.Equal(wantKeys, got) {
		return nil
	}
	i := 0
	for i < len(want) && i < len(got) && want[i].key == got[i] {
		i++
	}
	step, label, exp, act := len(f.Steps), "end of flow", "no more events", "no more events"
	if i < len(want) {
		step, exp = want[i].step, want[i].key
		label = f.Steps[step].Label
		if label == "" {
			label = f.Steps[step].Gate
		}
	}
	if i < len(got) {
		act = got[i]
	}
	return fmt.Errorf("flow %q: first difference at step index %d (%q): expected %s, got %s\n  expected keys: %v\n  actual keys:   %v",
		f.ID, step, label, exp, act, wantKeys, got)
}
