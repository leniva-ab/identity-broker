package main

import (
	"fmt"
	"io"
	"os"
)

// Overridden at build time with -ldflags "-X main.version=...".
var version = "dev"

func run(args []string, stdout io.Writer) int {
	if len(args) == 1 && args[0] == "version" {
		fmt.Fprintln(stdout, version)
		return 0
	}
	fmt.Fprintln(stdout, "usage: ibroker version")
	return 2
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout))
}
