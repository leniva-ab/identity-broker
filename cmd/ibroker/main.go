package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/leniva-ab/identity-broker/internal/policy"
)

// Overridden at build time with -ldflags "-X main.version=...".
var version = "dev"

const usage = `usage:
  ibroker version
  ibroker serve
  ibroker policy validate <dir>
  ibroker policy test <dir>
  ibroker policy explain <dir> <role> <claims.json>
  ibroker policy bundle <dir> <out.tar.gz>`

func run(args []string, stdout, stderr io.Writer) int {
	switch {
	case len(args) == 1 && args[0] == "version":
		fmt.Fprintln(stdout, version)
		return 0
	case len(args) == 1 && args[0] == "serve":
		return runServe(stderr)
	case len(args) >= 1 && args[0] == "policy":
		return runPolicy(args[1:], stdout, stderr)
	}
	fmt.Fprintln(stderr, usage)
	return 2
}

func runPolicy(args []string, stdout, stderr io.Writer) int {
	want := map[string]int{"validate": 1, "test": 1, "explain": 3, "bundle": 2}
	if len(args) == 0 || want[args[0]] == 0 || len(args)-1 != want[args[0]] {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	fail := func(err error) int {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	dir := args[1]
	switch args[0] {
	case "bundle":
		var buf bytes.Buffer
		sha, err := policy.BuildArchive(dir, &buf)
		if err != nil {
			return fail(err)
		}
		if err := writeAtomic(args[2], buf.Bytes()); err != nil {
			return fail(err)
		}
		fmt.Fprintf(stdout, "sha256:%s\n", sha)
		return 0
	}
	b, err := policy.LoadDir(dir)
	if err != nil {
		return fail(err)
	}
	switch args[0] {
	case "validate":
		fmt.Fprintln(stdout, "ok")
	case "test":
		failed := 0
		for _, r := range b.RunCases(time.Now()) {
			if !r.Pass {
				failed++
				fmt.Fprintf(stdout, "FAIL %s: %s (got %s)\n", r.Role, r.Name, r.Got)
			}
		}
		if failed > 0 {
			fmt.Fprintf(stderr, "error: %d case(s) failed\n", failed)
			return 1
		}
		fmt.Fprintln(stdout, "ok")
	case "explain":
		data, err := os.ReadFile(args[3])
		if err != nil {
			return fail(err)
		}
		claims, err := policy.ClaimsFromJSON(data)
		if err != nil {
			return fail(err)
		}
		fmt.Fprint(stdout, b.Explain(claims, args[2], time.Now()))
	}
	return 0
}

func writeAtomic(target string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(target), ".ibroker-bundle-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(f.Name(), 0o644)
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), target)
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}
