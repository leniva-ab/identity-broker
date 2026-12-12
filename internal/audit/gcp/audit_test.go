package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"cloud.google.com/go/logging"
	"cloud.google.com/go/logging/apiv2/loggingpb"
	"github.com/leniva-ab/identity-broker/internal/contracttest"
	"github.com/leniva-ab/identity-broker/internal/core"
	"google.golang.org/api/option"
	mrpb "google.golang.org/genproto/googleapis/api/monitoredres"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/encoding/protojson"
)

// noDetect skips monitored-resource autodetection, which probes the metadata server.
var noDetect = logging.CommonResource(&mrpb.MonitoredResource{Type: "global"})

// fakeLogging is an in-process Cloud Logging write endpoint.
type fakeLogging struct {
	loggingpb.UnimplementedLoggingServiceV2Server
	mu      sync.Mutex
	entries []*loggingpb.LogEntry
	logName string
	failure error
}

func (f *fakeLogging) WriteLogEntries(_ context.Context, r *loggingpb.WriteLogEntriesRequest) (*loggingpb.WriteLogEntriesResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failure != nil {
		return nil, f.failure
	}
	for _, e := range r.Entries {
		if strings.HasSuffix(e.LogName, "/diagnostic-log") {
			continue // the client library's own instrumentation entry
		}
		if e.LogName == "" {
			e.LogName = r.LogName
		}
		f.entries = append(f.entries, e)
	}
	return &loggingpb.WriteLogEntriesResponse{}, nil
}

func newFake(t *testing.T) (*fakeLogging, *logging.Client) {
	t.Helper()
	f := &fakeLogging{}
	lis := bufconn.Listen(1 << 20)
	srv := grpc.NewServer()
	loggingpb.RegisterLoggingServiceV2Server(srv, f)
	go func() { _ = srv.Serve(lis) }()
	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return lis.Dial() }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	c, err := logging.NewClient(context.Background(), "projects/p", option.WithGRPCConn(conn))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close(); srv.Stop() })
	return f, c
}

// TestWriteSendsJSONPayload_FakeServer: the entry carries the record as jsonPayload under the
// configured log name; the real API is only exercised in Phase 3.
func TestWriteSendsJSONPayload_FakeServer(t *testing.T) {
	f, c := newFake(t)
	a := NewWithClient(c, "ibroker-audit", noDetect)
	rec := core.AuditRecord{
		ID: "a1", Time: time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC), Kind: "token", Decision: "allow",
		Role: "release", OwnerID: 9, TokenSHA256: "abc", RepositoryIDs: []int64{1, 2},
		Permissions: core.Permissions{"contents": "read"},
	}
	if err := a.Write(context.Background(), rec); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.entries) != 1 {
		t.Fatalf("entries=%d, want 1: %v", len(f.entries), f.entries)
	}
	e := f.entries[0]
	if e.LogName != "projects/p/logs/ibroker-audit" {
		t.Fatalf("log name %q", e.LogName)
	}
	raw, err := protojson.Marshal(e.GetJsonPayload())
	if err != nil {
		t.Fatal(err)
	}
	var got core.AuditRecord
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got.ID != "a1" || got.Kind != "token" || got.OwnerID != 9 || got.TokenSHA256 != "abc" ||
		len(got.RepositoryIDs) != 2 || got.Permissions["contents"] != "read" || !got.Time.Equal(rec.Time) {
		t.Fatalf("payload: %s", raw)
	}
}

// TestWriteErrorsAreReturned_FakeServer: a failed write is an error, transient ones wrap
// core.ErrUnavailable; real API only in Phase 3.
func TestWriteErrorsAreReturned_FakeServer(t *testing.T) {
	f, c := newFake(t)
	a := NewWithClient(c, "ibroker-audit", noDetect)
	f.failure = status.Error(codes.Unavailable, "down")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second) // the client retries Unavailable until the deadline
	defer cancel()
	if err := a.Write(ctx, core.AuditRecord{ID: "x"}); !errors.Is(err, core.ErrUnavailable) {
		t.Fatalf("err=%v, want ErrUnavailable", err)
	}
	f.failure = status.Error(codes.PermissionDenied, "no")
	if err := a.Write(context.Background(), core.AuditRecord{ID: "x"}); err == nil || errors.Is(err, core.ErrUnavailable) {
		t.Fatalf("err=%v, want a permanent error", err)
	}
}

// TestWriteKeepsOrder_FakeServer: real API only in Phase 3.
func TestWriteKeepsOrder_FakeServer(t *testing.T) {
	f, c := newFake(t)
	a := NewWithClient(c, "l", noDetect)
	for _, id := range []string{"1", "2", "3"} {
		if err := a.Write(context.Background(), core.AuditRecord{ID: id}); err != nil {
			t.Fatal(err)
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.entries) != 3 {
		t.Fatalf("entries=%d", len(f.entries))
	}
	for i, id := range []string{"1", "2", "3"} {
		if got := f.entries[i].GetJsonPayload().GetFields()["ID"].GetStringValue(); got != id {
			t.Fatalf("entry %d id=%q", i, got)
		}
	}
}

// TestAuditContract_FakeServer runs the shared suite against the fake; real API only in Phase 3.
func TestAuditContract_FakeServer(t *testing.T) {
	contracttest.RunAuditLog(t, func(t *testing.T) (core.AuditLog, func() []core.AuditRecord) {
		f, c := newFake(t)
		read := func() []core.AuditRecord {
			f.mu.Lock()
			defer f.mu.Unlock()
			var recs []core.AuditRecord
			for _, e := range f.entries {
				raw, err := protojson.Marshal(e.GetJsonPayload())
				if err != nil {
					t.Fatal(err)
				}
				r, err := contracttest.DecodeAuditRecord(raw)
				if err != nil {
					t.Fatal(err)
				}
				recs = append(recs, r)
			}
			return recs
		}
		return NewWithClient(c, "ibroker-audit", noDetect), read
	})
}
