// Command results turns `go test -json` output of the in-process end-to-end suite into
// contract-results.json (SPEC §15.1). It exits 1 when a test failed or none ran.
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

const repoName = "identity-broker"

// suite says which tests of a `go test -json` stream are contract tests, how they are named in
// the results file and which ones must be present.
type suite struct {
	re       *regexp.Regexp
	id       func(m []string) string
	expected []string
}

var idRe = regexp.MustCompile(`^TestInProcess/(A-\d\d|flow-[a-z0-9-]+)$`)

func inProcessSuite() suite {
	return suite{re: idRe, id: func(m []string) string { return repoName + "/" + m[1] }, expected: expected()}
}

// composeSteps are the subtests of TestComposeAWS and TestComposeGCP.
var composeSteps = []string{"healthz", "provision", "seed", "onboard", "token-allow", "token-deny", "webhook"}

func composeSuite(variants []string) suite {
	var ids []string
	for _, v := range variants {
		for _, s := range composeSteps {
			ids = append(ids, fmt.Sprintf("%s/compose-%s/%s", repoName, v, s))
		}
	}
	return suite{
		re: regexp.MustCompile(`^TestCompose(AWS|GCP)/([a-z-]+)$`),
		id: func(m []string) string {
			return fmt.Sprintf("%s/compose-%s/%s", repoName, strings.ToLower(m[1]), m[2])
		},
		expected: ids,
	}
}

type result struct {
	TestID string `json:"test_id"`
	Result string `json:"result"`
	Commit string `json:"commit"`
	RunURL string `json:"run_url"`
}

type event struct {
	Action string
	Test   string
	Output string
}

// collect reads test2json events and returns one result per contract test, in first-seen order.
func collect(r io.Reader, commit string) ([]result, error) {
	return collectWith(r, commit, inProcessSuite())
}

func collectWith(r io.Reader, commit string, su suite) ([]result, error) {
	var out []result
	idx := map[string]int{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 || line[0] != '{' {
			continue
		}
		var ev event
		if err := json.Unmarshal(line, &ev); err != nil {
			return nil, fmt.Errorf("bad test event: %w", err)
		}
		m := su.re.FindStringSubmatch(ev.Test)
		if m == nil || (ev.Action != "pass" && ev.Action != "fail" && ev.Action != "skip") {
			continue
		}
		res := ev.Action
		if res == "skip" {
			res = "fail"
		}
		id := su.id(m)
		if i, ok := idx[id]; ok {
			out[i].Result = res
			continue
		}
		idx[id] = len(out)
		out = append(out, result{TestID: id, Result: res, Commit: commit})
	}
	return out, sc.Err()
}

func main() {
	outPath := flag.String("o", "bin/contract-results.json", "output file")
	mode := flag.String("mode", "inprocess", "inprocess or compose")
	variants := flag.String("variants", "aws,gcp", "compose variants that must be present")
	flag.Parse()
	su := inProcessSuite()
	switch *mode {
	case "inprocess":
	case "compose":
		su = composeSuite(strings.Split(*variants, ","))
	default:
		fmt.Fprintln(os.Stderr, "unknown -mode", *mode)
		os.Exit(2)
	}
	commit, err := exec.Command("git", "rev-parse", "HEAD").Output()
	if err != nil {
		fmt.Fprintln(os.Stderr, "git rev-parse HEAD:", err)
		os.Exit(1)
	}
	res, err := collectWith(os.Stdin, strings.TrimSpace(string(commit)), su)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if res == nil {
		res = []result{}
	}
	data, _ := json.MarshalIndent(res, "", "  ")
	if err := os.MkdirAll(filepath.Dir(*outPath), 0o755); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := os.WriteFile(*outPath, append(data, '\n'), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	failed := 0
	for _, r := range res {
		if r.Result != "pass" {
			failed++
			fmt.Fprintln(os.Stderr, "FAIL", r.TestID)
		}
	}
	if m := missingFrom(res, su.expected); len(m) > 0 {
		fmt.Fprintln(os.Stderr, "missing contract tests:", strings.Join(m, " "))
		os.Exit(1)
	}
	if err := verdict(len(res), failed); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("%d contract tests passed, results in %s\n", len(res), *outPath)
}

// expected lists every contract test the suite must report: A-01..A-41 without A-22 (real
// end-to-end only) and A-38 (an IaC test), the main flows and every drill scene.
func expected() []string {
	var ids []string
	for i := 1; i <= 41; i++ {
		if i != 22 && i != 38 {
			ids = append(ids, fmt.Sprintf("%s/A-%02d", repoName, i))
		}
	}
	for _, f := range []string{"exchange", "deps", "deploy", "onboarding", "bundle"} {
		ids = append(ids, repoName+"/flow-"+f)
	}
	for i := 1; i <= 7; i++ {
		ids = append(ids, fmt.Sprintf("%s/flow-tokdrills-scene-%d", repoName, i))
	}
	for i := 1; i <= 5; i++ {
		ids = append(ids, fmt.Sprintf("%s/flow-hookdrills-scene-%d", repoName, i))
	}
	return ids
}

func missing(res []result) []string { return missingFrom(res, expected()) }

func missingFrom(res []result, want []string) []string {
	seen := map[string]bool{}
	for _, r := range res {
		seen[r.TestID] = true
	}
	var out []string
	for _, id := range want {
		if !seen[id] {
			out = append(out, id)
		}
	}
	return out
}

func verdict(total, failed int) error {
	switch {
	case total == 0:
		return errors.New("no contract tests ran")
	case failed > 0:
		return fmt.Errorf("%d of %d contract tests failed", failed, total)
	}
	return nil
}
