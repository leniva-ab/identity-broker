//go:build emulator

package dynamodb_test

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsddb "github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
	"github.com/leniva-ab/identity-broker/internal/awsx/emutest"
	"github.com/leniva-ab/identity-broker/internal/contracttest"
	"github.com/leniva-ab/identity-broker/internal/core"
	"github.com/leniva-ab/identity-broker/internal/store/dynamodb"
)

var runID atomic.Int64

var (
	tableOnce sync.Once
	table     = fmt.Sprintf("ibroker-test-%d", time.Now().UnixNano())
)

// createTable makes the one table every case shares; creating a table takes seconds.
func createTable(t *testing.T, cfg aws.Config) {
	t.Helper()
	c := awsddb.NewFromConfig(cfg)
	if _, err := c.CreateTable(context.Background(), &awsddb.CreateTableInput{
		TableName:            aws.String(table),
		AttributeDefinitions: []types.AttributeDefinition{{AttributeName: aws.String("pk"), AttributeType: types.ScalarAttributeTypeS}},
		KeySchema:            []types.KeySchemaElement{{AttributeName: aws.String("pk"), KeyType: types.KeyTypeHash}},
		BillingMode:          types.BillingModePayPerRequest,
	}); err != nil {
		t.Fatalf("create table: %v", err)
	}
	// The table becomes usable asynchronously on AWS; wait on its status.
	w := awsddb.NewTableExistsWaiter(c)
	if err := w.Wait(context.Background(), &awsddb.DescribeTableInput{TableName: &table}, time.Minute); err != nil {
		t.Fatal(err)
	}
}

// newStore gives each case its own key prefix, so cases never see each other's items.
func newStore(t *testing.T, now func() time.Time) *dynamodb.Store {
	t.Helper()
	cfg := emutest.Config(t)
	tableOnce.Do(func() { createTable(t, cfg) })
	prefix := fmt.Sprintf("c%d#", runID.Add(1))
	return dynamodb.New(cfg, table, dynamodb.WithClock(now), dynamodb.WithPrefix(prefix))
}

func TestStoreContract_Emulator(t *testing.T) {
	contracttest.RunStateStore(t, func(t *testing.T) (core.StateStore, *contracttest.Clock) {
		clk := contracttest.NewClock()
		return newStore(t, clk.Now), clk
	})
}

func TestStoreContract_EmulatorRealClock(t *testing.T) {
	contracttest.RunStateStore(t, func(t *testing.T) (core.StateStore, *contracttest.Clock) {
		return newStore(t, nil), nil
	})
}

func TestReserveRejectsBadKind_Emulator(t *testing.T) {
	s := newStore(t, nil)
	for _, kind := range []string{"", "a#b"} {
		if _, err := s.Reserve(context.Background(), kind, "k", time.Now().Add(time.Hour)); err == nil {
			t.Fatalf("kind %q must be rejected", kind)
		}
	}
}

func TestReserveLongAndLookalikeKeys_Emulator(t *testing.T) {
	s := newStore(t, nil)
	ctx := context.Background()
	exp := time.Now().Add(time.Hour)
	long := make([]byte, 3000)
	for i := range long {
		long[i] = 'a'
	}
	if ok, err := s.Reserve(ctx, "jti", string(long), exp); err != nil || !ok {
		t.Fatalf("long key: ok=%v err=%v", ok, err)
	}
	if ok, err := s.Reserve(ctx, "jti", string(long), exp); err != nil || ok {
		t.Fatalf("long key twice: ok=%v err=%v", ok, err)
	}
	if ok, err := s.Reserve(ctx, "jti", "h#anything", exp); err != nil || !ok {
		t.Fatalf("lookalike key must not alias a hashed key: ok=%v err=%v", ok, err)
	}
}

func TestAppIDUniqueUnderRace_Emulator(t *testing.T) {
	s := newStore(t, nil)
	var wins atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := core.Registration{OwnerID: int64(i + 1), Role: "deploy", AppID: 4242, KeyRef: "k", Status: "registered"}
			if err := s.PutRegistration(context.Background(), r); err == nil {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("%d registrations claimed one app id, want 1", wins.Load())
	}
	if _, ok, err := s.GetRegistrationByAppID(context.Background(), 4242); err != nil || !ok {
		t.Fatalf("lookup: ok=%v err=%v", ok, err)
	}
}
