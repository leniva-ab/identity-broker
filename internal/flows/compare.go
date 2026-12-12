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

// Scene is one independent scenario of a flow, such as one attack of a drill flow.
type Scene struct {
	Name string
	Flow Flow
}

// Scenes splits f at its scene markers. A step belongs to the most recent marker, and
// every part keeps the parent's ID. A flow without markers is one scene with no name.
func Scenes(f Flow) ([]Scene, error) {
	if len(f.Steps) == 0 {
		return nil, fmt.Errorf("flow %q has no steps", f.ID)
	}
	if f.Steps[0].Scene == "" {
		for _, s := range f.Steps {
			if s.Scene != "" {
				return nil, fmt.Errorf("flow %q: step 0 has no scene but later steps do", f.ID)
			}
		}
		return []Scene{{Flow: f}}, nil
	}
	var out []Scene
	for _, s := range f.Steps {
		if s.Scene != "" {
			for _, o := range out {
				if o.Name == s.Scene {
					return nil, fmt.Errorf("flow %q: duplicate scene %q", f.ID, s.Scene)
				}
			}
			part := f
			part.Steps = nil
			out = append(out, Scene{Name: s.Scene, Flow: part})
		}
		last := &out[len(out)-1]
		last.Flow.Steps = append(last.Flow.Steps, s)
	}
	return out, nil
}

// CompareScene compares the events of one run of the named scene with that scene's trace
// keys. Step indexes in the error count from the scene's first step.
func CompareScene(f Flow, scene string, events []trace.Event) error {
	scenes, err := Scenes(f)
	if err != nil {
		return err
	}
	for _, s := range scenes {
		if s.Name == scene {
			if err := Compare(s.Flow, events); err != nil {
				return fmt.Errorf("scene %q: %w", scene, err)
			}
			return nil
		}
	}
	return fmt.Errorf("flow %q has no scene %q", f.ID, scene)
}
