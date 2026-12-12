// Package flows loads, lints and compares the data-driven flow diagrams in docs/flows
// (SPEC §15). The same files drive the player in site/ and the end-to-end trace check.
package flows

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// Variant is text that is either the same on every cloud or differs per cloud.
type Variant struct {
	All     string
	ByCloud map[string]string
}

func (v *Variant) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		*v = Variant{All: s}
		return nil
	}
	m := map[string]string{}
	if err := json.Unmarshal(b, &m); err != nil {
		return errors.New("must be a string or an object of cloud to string")
	}
	*v = Variant{ByCloud: m}
	return nil
}

func (v Variant) empty() bool { return v.All == "" && len(v.ByCloud) == 0 }

// Node is one box in the diagram. Layout coordinates and icons live in the player.
type Node struct {
	ID       string  `json:"id"`
	Category string  `json:"category"`
	Badge    Variant `json:"badge"`
	Name     Variant `json:"name"`
	Sub      Variant `json:"sub"`
}

// Nodes is the node table by ID.
type Nodes map[string]Node

type Guard struct {
	Threat  string   `json:"threat"`
	Control string   `json:"control"`
	Tests   []string `json:"tests"`
}

// Step is one arrow between two nodes, or a guardrail check when Gate is set.
// Trace is the internal/trace key of the port call the code makes at this step; Repeat
// says the call is made that many times in a row (default once).
type Step struct {
	From    string   `json:"from"`
	To      string   `json:"to"`
	Kind    string   `json:"kind,omitempty"`
	Label   string   `json:"label,omitempty"`
	Why     string   `json:"why"`
	Ref     string   `json:"ref,omitempty"`
	Gate    string   `json:"gate,omitempty"`
	Result  string   `json:"result,omitempty"`
	Guard   *Guard   `json:"guard,omitempty"`
	Trace   string   `json:"trace,omitempty"`
	Repeat  int      `json:"repeat,omitempty"`
	Scene   string   `json:"scene,omitempty"`
	Blocked bool     `json:"blocked,omitempty"`
	Proto   *Variant `json:"proto,omitempty"`
}

// Flow is one docs/flows/<id>.json file. Gates is ordered by the player in file order.
type Flow struct {
	ID    string            `json:"id"`
	Name  string            `json:"name"`
	Mode  string            `json:"mode"`
	Goal  string            `json:"goal"`
	Gates map[string]string `json:"gates,omitempty"`
	Steps []Step            `json:"steps"`
}

const (
	indexFile = "index.json"
	nodesFile = "nodes.json"
)

func decodeStrict(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	if dec.More() {
		return fmt.Errorf("%s: trailing data", filepath.Base(path))
	}
	return nil
}

// scan reads the whole directory and reports every structural problem it finds.
// The flows come back in index order.
func scan(dir string) ([]Flow, Nodes, []error) {
	var errs []error
	var list []Node
	nodes := Nodes{}
	if err := decodeStrict(filepath.Join(dir, nodesFile), &list); err != nil {
		errs = append(errs, err)
	}
	for _, n := range list {
		if _, dup := nodes[n.ID]; dup {
			errs = append(errs, fmt.Errorf("duplicate node id %q", n.ID))
		}
		nodes[n.ID] = n
	}

	var index []string
	if err := decodeStrict(filepath.Join(dir, indexFile), &index); err != nil {
		errs = append(errs, err)
	}
	files, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		return nil, nodes, append(errs, err)
	}
	byID := map[string]Flow{}
	onDisk := map[string]bool{}
	slices.Sort(files)
	for _, p := range files {
		base := strings.TrimSuffix(filepath.Base(p), ".json")
		if base == "index" || base == "nodes" {
			continue
		}
		onDisk[base] = true
		var f Flow
		if err := decodeStrict(p, &f); err != nil {
			errs = append(errs, err)
			continue
		}
		if f.ID != base {
			errs = append(errs, fmt.Errorf("%s.json: flow id %q does not match the file name", base, f.ID))
		}
		if _, dup := byID[f.ID]; dup {
			errs = append(errs, fmt.Errorf("duplicate flow id %q (in %s.json)", f.ID, base))
			continue
		}
		byID[f.ID] = f
	}

	var flows []Flow
	listed := map[string]bool{}
	for _, id := range index {
		if listed[id] {
			errs = append(errs, fmt.Errorf("index.json lists %q twice", id))
			continue
		}
		listed[id] = true
		if !onDisk[id] {
			errs = append(errs, fmt.Errorf("index lists %q but %s.json does not exist", id, id))
			continue
		}
		if f, ok := byID[id]; ok {
			flows = append(flows, f)
		}
	}
	for id := range onDisk {
		if !listed[id] {
			errs = append(errs, fmt.Errorf("%s.json is not listed in index.json", id))
		}
	}
	slices.SortFunc(errs, func(a, b error) int { return strings.Compare(a.Error(), b.Error()) })
	return flows, nodes, errs
}

// Load reads dir/index.json, dir/nodes.json and every listed flow. It fails on any
// structural problem; Lint adds the content checks.
func Load(dir string) ([]Flow, Nodes, error) {
	flows, nodes, errs := scan(dir)
	if len(errs) > 0 {
		return nil, nil, errors.Join(errs...)
	}
	return flows, nodes, nil
}
