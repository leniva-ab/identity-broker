package trace_test

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/leniva-ab/identity-broker/internal/core"
	"github.com/leniva-ab/identity-broker/internal/trace"
)

type fakeVerifier struct{ err error }

func (f fakeVerifier) Verify(context.Context, string) (core.Claims, error) {
	return core.Claims{}, f.err
}

type fakeCustody struct{ err error }

func (f fakeCustody) SignPKCS1v15SHA256(context.Context, string, [32]byte) ([]byte, error) {
	return nil, f.err
}
func (f fakeCustody) Import(context.Context, string, []byte) error { return f.err }
func (f fakeCustody) Describe(context.Context, string) (core.KeyState, error) {
	var ks core.KeyState
	return ks, f.err
}

type fakeStore struct{ err error }

func (f fakeStore) Reserve(context.Context, string, string, time.Time) (bool, error) {
	return false, f.err
}
func (f fakeStore) Release(context.Context, string, string) error            { return f.err }
func (f fakeStore) DeleteRegistration(context.Context, int64, string) error  { return f.err }
func (f fakeStore) PutRegistration(context.Context, core.Registration) error { return f.err }
func (f fakeStore) GetRegistration(context.Context, int64, string) (core.Registration, bool, error) {
	return core.Registration{}, false, f.err
}
func (f fakeStore) GetRegistrationByAppID(context.Context, int64) (core.Registration, bool, error) {
	return core.Registration{}, false, f.err
}
func (f fakeStore) PutOnboardingState(context.Context, core.OnboardingState) error { return f.err }
func (f fakeStore) ConsumeOnboardingState(context.Context, string, time.Time) (core.OnboardingState, bool, error) {
	return core.OnboardingState{}, false, f.err
}
func (f fakeStore) PeekOnboardingState(context.Context, string, time.Time) (core.OnboardingState, bool, error) {
	return core.OnboardingState{}, false, f.err
}

type fakeAudit struct{ err error }

func (f fakeAudit) Write(context.Context, core.AuditRecord) error { return f.err }

type fakeSecrets struct{ err error }

func (f fakeSecrets) Get(context.Context, string) ([]byte, error) { return nil, f.err }
func (f fakeSecrets) Put(context.Context, string, []byte) error   { return f.err }

type fakeSCM struct{ err error }

func (f fakeSCM) FindInstallation(context.Context, string, int64) (int64, error) { return 0, f.err }
func (f fakeSCM) InstallationRepos(context.Context, string, int64) ([]core.Repo, error) {
	return nil, f.err
}
func (f fakeSCM) MintToken(context.Context, string, int64, []int64, core.Permissions) (core.Token, error) {
	return core.Token{}, f.err
}
func (f fakeSCM) RevokeToken(context.Context, string) error { return f.err }
func (f fakeSCM) AppForJWT(context.Context, string) (core.AppInfo, error) {
	return core.AppInfo{}, f.err
}
func (f fakeSCM) FindEnterpriseInstallation(context.Context, string, string) (int64, error) {
	return 0, f.err
}
func (f fakeSCM) MintEnterpriseToken(context.Context, string, int64, core.Permissions) (core.Token, error) {
	return core.Token{}, f.err
}
func (f fakeSCM) AccessibleRepos(context.Context, string, string, string) ([]core.Repo, error) {
	return nil, f.err
}
func (f fakeSCM) InstallOnOrg(context.Context, string, string, string, string, []string) (int64, error) {
	return 0, f.err
}
func (f fakeSCM) AddRepos(context.Context, string, string, string, int64, []string) error {
	return f.err
}
func (f fakeSCM) GetPullRequest(context.Context, string, string, int) (core.PullRequest, error) {
	return core.PullRequest{}, f.err
}
func (f fakeSCM) ListPRFiles(context.Context, string, string, int) ([]core.PRFile, error) {
	return nil, f.err
}
func (f fakeSCM) ListPRCommits(context.Context, string, string, int) ([]core.PRCommit, error) {
	return nil, f.err
}
func (f fakeSCM) Approve(context.Context, string, string, int, string) error { return f.err }
func (f fakeSCM) EnableAutoMerge(context.Context, string, string, string, string) error {
	return f.err
}
func (f fakeSCM) GetDeployment(context.Context, string, string, int64) (core.Deployment, error) {
	return core.Deployment{}, f.err
}
func (f fakeSCM) RefProtected(context.Context, string, string, string) (bool, error) {
	return false, f.err
}
func (f fakeSCM) CheckRuns(context.Context, string, string, string) ([]core.CheckRun, error) {
	return nil, f.err
}
func (f fakeSCM) BranchHead(context.Context, string, string, string) (string, error) {
	return "", f.err
}
func (f fakeSCM) RunCheckSuiteID(context.Context, string, string, int64) (int64, error) {
	return 0, f.err
}
func (f fakeSCM) AnswerDeployment(context.Context, string, string, string, string, string) error {
	return f.err
}
func (f fakeSCM) RepoEmpty(context.Context, string, string) (bool, error) { return false, f.err }
func (f fakeSCM) GetOrgRuleset(context.Context, string, string, int64) ([]core.BypassActor, error) {
	return nil, f.err
}
func (f fakeSCM) GetRepoRuleset(context.Context, string, string, int64) ([]core.BypassActor, error) {
	return nil, f.err
}
func (f fakeSCM) ConvertManifest(context.Context, string) (core.Conversion, error) {
	return core.Conversion{}, f.err
}

type wrapped struct {
	port reflect.Type
	impl any
}

func allWrapped(r *trace.Recorder, err error) []wrapped {
	return []wrapped{
		{reflect.TypeFor[core.IdentityVerifier](), trace.WrapVerifier(fakeVerifier{err}, r)},
		{reflect.TypeFor[core.KeyCustody](), trace.WrapCustody(fakeCustody{err}, r)},
		{reflect.TypeFor[core.StateStore](), trace.WrapStore(fakeStore{err}, r)},
		{reflect.TypeFor[core.SCM](), trace.WrapSCM(fakeSCM{err}, r)},
		{reflect.TypeFor[core.SecretStore](), trace.WrapSecrets(fakeSecrets{err}, r)},
		{reflect.TypeFor[core.AuditLog](), trace.WrapAudit(fakeAudit{err}, r)},
	}
}

func ev(to, key string) trace.Event { return trace.Event{From: "broker", To: to, Key: key} }

func TestWrapRecordsInOrder(t *testing.T) {
	r := &trace.Recorder{}
	ctx := context.Background()
	v := trace.WrapVerifier(fakeVerifier{}, r)
	s := trace.WrapStore(fakeStore{}, r)
	k := trace.WrapCustody(fakeCustody{}, r)
	g := trace.WrapSCM(fakeSCM{}, r)
	a := trace.WrapAudit(fakeAudit{}, r)
	sec := trace.WrapSecrets(fakeSecrets{}, r)

	_, _ = v.Verify(ctx, "x")
	_, _ = s.Reserve(ctx, "jti", "k", time.Time{})
	_, _ = g.FindInstallation(ctx, "j", 1)
	_, _ = g.MintToken(ctx, "j", 1, nil, core.Permissions{})
	_, _ = k.SignPKCS1v15SHA256(ctx, "ref", [32]byte{})
	_, _ = sec.Get(ctx, "n")
	_ = a.Write(ctx, core.AuditRecord{})

	want := []trace.Event{
		ev("oidc", "oidc.verify"),
		ev("store", "store.reserve"),
		ev("ghapi", "ghapi.find_installation"),
		ev("ghapi", "ghapi.mint"),
		ev("kms", "kms.sign"),
		ev("secrets", "secrets.get"),
		ev("logs", "audit.write"),
	}
	if got := r.Events(); !slices.Equal(got, want) {
		t.Fatalf("events = %v, want %v", got, want)
	}
	r.Reset()
	if n := len(r.Events()); n != 0 {
		t.Fatalf("after Reset: %d events", n)
	}
}

func TestEventsReturnsCopy(t *testing.T) {
	r := &trace.Recorder{}
	_, _ = trace.WrapVerifier(fakeVerifier{}, r).Verify(context.Background(), "x")
	r.Events()[0].Key = "mutated"
	if got := r.Events()[0].Key; got != "oidc.verify" {
		t.Fatalf("Events leaked internal slice, key = %q", got)
	}
}

func TestEveryMethodRecorded(t *testing.T) {
	if !slices.IsSorted(trace.Keys) {
		t.Fatalf("Keys not sorted: %v", trace.Keys)
	}
	seen := map[string]string{}
	for _, w := range allWrapped(&trace.Recorder{}, nil) {
		r := &trace.Recorder{}
		impl := rewrap(t, w.port, r)
		for i := range w.port.NumMethod() {
			m := w.port.Method(i)
			r.Reset()
			callZero(t, impl, m.Name)
			evs := r.Events()
			if len(evs) != 1 {
				t.Fatalf("%s.%s recorded %d events, want 1", w.port.Name(), m.Name, len(evs))
			}
			e := evs[0]
			if e.From != "broker" || !slices.Contains(trace.Keys, e.Key) {
				t.Fatalf("%s.%s bad event %+v", w.port.Name(), m.Name, e)
			}
			if prev, dup := seen[e.Key]; dup {
				t.Fatalf("key %s used by %s and %s.%s", e.Key, prev, w.port.Name(), m.Name)
			}
			seen[e.Key] = w.port.Name() + "." + m.Name
		}
	}
	for _, k := range trace.Keys {
		if _, ok := seen[k]; !ok {
			t.Errorf("key %s has no port method", k)
		}
	}
}

// rewrap returns the wrapper for port bound to r.
func rewrap(t *testing.T, port reflect.Type, r *trace.Recorder) any {
	t.Helper()
	for _, w := range allWrapped(r, nil) {
		if w.port == port {
			return w.impl
		}
	}
	t.Fatalf("no wrapper for %s", port)
	return nil
}

func callZero(t *testing.T, impl any, name string) {
	t.Helper()
	m := reflect.ValueOf(impl).MethodByName(name)
	args := make([]reflect.Value, m.Type().NumIn())
	for i := range args {
		args[i] = reflect.Zero(m.Type().In(i))
	}
	args[0] = reflect.ValueOf(context.Background())
	m.Call(args)
}

func TestRecordsOnError(t *testing.T) {
	boom := errors.New("boom")
	r := &trace.Recorder{}
	_, err := trace.WrapSCM(fakeSCM{boom}, r).MintToken(context.Background(), "j", 1, nil, core.Permissions{})
	if !errors.Is(err, boom) {
		t.Fatalf("error not passed through: %v", err)
	}
	if got, want := r.Events(), []trace.Event{ev("ghapi", "ghapi.mint")}; !slices.Equal(got, want) {
		t.Fatalf("events = %v, want %v", got, want)
	}
	for _, w := range allWrapped(r, boom) {
		r.Reset()
		callZero(t, w.impl, w.port.Method(0).Name)
		if n := len(r.Events()); n != 1 {
			t.Fatalf("%s: %d events on error, want 1", w.port.Name(), n)
		}
	}
}

func TestConcurrentSafe(t *testing.T) {
	r := &trace.Recorder{}
	st := trace.WrapStore(fakeStore{}, r)
	const workers, per = 16, 50
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for range per {
				_, _ = st.Reserve(context.Background(), "k", "v", time.Time{})
				_ = r.Events()
			}
		})
	}
	wg.Wait()
	if n := len(r.Events()); n != workers*per {
		t.Fatalf("events = %d, want %d", n, workers*per)
	}
}
