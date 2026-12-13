// Command smeefwd forwards the events of a smee.io channel to the broker's webhook endpoint.
// It exists because the stock smee client re-serializes the body with JSON.stringify; this one
// copies the bytes of the event's "body" member as they arrive (json.RawMessage, never decoded),
// so the X-Hub-Signature-256 header still matches, provided smee's own serialization of the
// stored payload keeps GitHub's bytes (R4: not proven, see the RUNBOOK). Test tooling for the
// Phase 2 spikes only.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

// maxLine bounds one SSE line; GitHub's webhook payload limit is 25 MiB.
var maxLine = 25 << 20

// deliver has a timeout; the stream client has none because the stream is meant to stay open.
var deliver = &http.Client{Timeout: 30 * time.Second}

const smeePrefix = "https://smee.io/"

func checkSource(u string) error {
	if !strings.HasPrefix(u, smeePrefix) || len(u) == len(smeePrefix) {
		return fmt.Errorf("source must be a %s<channel> URL", smeePrefix)
	}
	return nil
}

func main() {
	source := flag.String("source", os.Getenv("SMEE_URL"), "smee.io channel URL (default $SMEE_URL)")
	target := flag.String("target", "http://ibroker:8080/v1/webhooks/github", "broker webhook URL")
	flag.Parse()
	if *source == "" {
		fmt.Fprintln(os.Stderr, "smeefwd: -source or SMEE_URL is required")
		os.Exit(2)
	}
	if err := checkSource(*source); err != nil {
		fmt.Fprintln(os.Stderr, "smeefwd:", err)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	if err := run(ctx, *source, *target, os.Stderr); err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintln(os.Stderr, "smeefwd:", err)
		os.Exit(1)
	}
}

// run streams the channel until ctx ends, reconnecting after a dropped stream.
func run(ctx context.Context, source, target string, log io.Writer) error {
	for {
		err := stream(ctx, source, target, log)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		fmt.Fprintf(log, "smeefwd: stream ended (%v), reconnecting\n", err)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
}

func stream(ctx context.Context, source, target string, log io.Writer) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "text/event-stream")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("smee answered %d", resp.StatusCode)
	}
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 0, min(64<<10, maxLine)), maxLine)
	var data []byte
	for sc.Scan() {
		line := sc.Bytes()
		switch {
		case len(line) == 0:
			if len(data) > 0 {
				forward(ctx, data, target, log)
				data = nil
			}
		case bytes.HasPrefix(line, []byte("data:")):
			v := bytes.TrimPrefix(bytes.TrimPrefix(line, []byte("data:")), []byte(" "))
			if len(data) > 0 {
				data = append(data, '\n')
			}
			if len(data)+len(v) > maxLine {
				return errors.New("event data exceeds the size limit")
			}
			data = append(data, v...)
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	return io.EOF
}

// forward posts one event. Events without a body (ready, ping) are skipped.
func forward(ctx context.Context, data []byte, target string, log io.Writer) {
	var ev map[string]json.RawMessage
	if json.Unmarshal(data, &ev) != nil {
		return
	}
	body, ok := ev["body"]
	if !ok {
		return
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		fmt.Fprintln(log, "smeefwd:", err)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	for k, raw := range ev {
		k = strings.ToLower(k)
		if !strings.HasPrefix(k, "x-github-") && k != "x-hub-signature-256" {
			continue
		}
		var v string
		if json.Unmarshal(raw, &v) == nil {
			req.Header.Set(k, v)
		}
	}
	resp, err := deliver.Do(req)
	if err != nil {
		fmt.Fprintf(log, "smeefwd: deliver %s: %v\n", req.Header.Get("X-GitHub-Delivery"), err)
		return
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	fmt.Fprintf(log, "smeefwd: %s %s -> %d\n", req.Header.Get("X-GitHub-Event"), req.Header.Get("X-GitHub-Delivery"), resp.StatusCode)
}
