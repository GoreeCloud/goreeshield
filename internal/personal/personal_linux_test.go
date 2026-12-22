//go:build linux

package personal

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/GoreeCloud/goreeshield/internal/identity"
	"github.com/GoreeCloud/goreeshield/internal/identity/issuertest"
	"github.com/GoreeCloud/goreeshield/internal/scoped"
)

const (
	metrics = "demo-local-metrics"
	remote  = "demo-remote-assistance"
	alice   = "11111111-aaaa-4aaa-8aaa-111111111111"
	bob     = "22222222-bbbb-4bbb-8bbb-222222222222"
	both    = identity.ReadScope + " " + identity.WriteScope
)

type fixture struct {
	*issuertest.Issuer
	t    *testing.T
	root string
}

func setup(t *testing.T) (*fixture, *Service) {
	t.Helper()
	f := &fixture{issuertest.New(t), t, filepath.Join(t.TempDir(), "choices")}
	return f, f.service("personal", "home")
}

func (f *fixture) service(space, instance string) *Service {
	f.t.Helper()
	c, err := identity.Connect(f.t.Context(), identity.Config{Issuer: f.Space(space), Secret: issuertest.Secret,
		Clients: []string{issuertest.App}, Instance: instance, RootCAs: f.Roots()})
	if err != nil {
		f.t.Fatal(err)
	}
	s, err := New(c, scoped.Directory{Root: f.root})
	if err != nil {
		f.t.Fatal(err)
	}
	return s
}

func (f *fixture) token(subject, scope string) string {
	return f.Token(f.t, "personal", subject, scope, nil)
}

func allow(t *testing.T, s *Service, token, purpose string) View {
	t.Helper()
	_, digest, err := s.Explain(t.Context(), token, purpose, true)
	if err != nil {
		t.Fatal(err)
	}
	v, err := s.Allow(t.Context(), token, purpose, digest)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func expect(t *testing.T, s *Service, token string, want ...string) View {
	t.Helper()
	v, err := s.View(t.Context(), token)
	if err != nil || len(v.Allowed) != len(want) || len(want) > 0 && !reflect.DeepEqual(v.Allowed, want) {
		t.Fatalf("got %v %v, want %v", v, err, want)
	}
	return v
}

// everyCall runs each operation with one token and reports any that succeeds.
func everyCall(t *testing.T, s *Service, token string, want error) {
	t.Helper()
	for name, call := range map[string]func() error{
		"view":    func() error { _, err := s.View(t.Context(), token); return err },
		"explain": func() error { _, _, err := s.Explain(t.Context(), token, metrics, true); return err },
		"allow": func() error {
			_, err := s.Allow(t.Context(), token, metrics, strings.Repeat("0", 64))
			return err
		},
		"withdraw":     func() error { _, err := s.Withdraw(t.Context(), token, metrics); return err },
		"withdraw all": func() error { _, err := s.Withdraw(t.Context(), token); return err },
	} {
		if err := call(); !errors.Is(err, want) {
			t.Errorf("%s: got %v, want %v", name, err, want)
		}
	}
}

func TestPersonManagesOnlyTheirOwnChoices(t *testing.T) {
	f, s := setup(t)
	a, b := f.token(alice, both), f.token(bob, both)
	expect(t, s, a)
	allow(t, s, a, metrics)
	allow(t, s, a, remote)
	allow(t, s, b, metrics)
	expect(t, s, a, metrics, remote)

	if _, err := s.Withdraw(t.Context(), a); err != nil {
		t.Fatal(err)
	}
	expect(t, s, a)
	expect(t, s, b, metrics)
	// A later sign-in and a restarted service find the same person's choices.
	expect(t, f.service("personal", "home"), f.token(bob, both), metrics)
}

func TestSameSubjectInAnotherSpaceOrInstanceIsSomeoneElse(t *testing.T) {
	f, s := setup(t)
	allow(t, s, f.token(alice, both), metrics)

	family := f.service("family", "home")
	expect(t, family, f.Token(t, "family", alice, both, nil))
	expect(t, f.service("personal", "office"), f.token(alice, both))

	// Each Space refuses the other's tokens, even when signed by the same key.
	everyCall(t, family, f.token(alice, both), ErrDenied)
	everyCall(t, s, f.Token(t, "family", alice, both, nil), ErrDenied)
}

func TestUnacceptableTokensReachNothing(t *testing.T) {
	f, s := setup(t)
	good := f.token(alice, both)
	allow(t, s, good, metrics)
	now := time.Now().Unix()
	for name, changes := range map[string]issuertest.Claims{
		"another audience":   {"aud": "mesh-api"},
		"several audiences":  {"aud": []string{"shield-api", "mesh-api"}},
		"ID token type":      {"typ": "JWT"},
		"expired":            {"iat": now - 290, "exp": now - 10},
		"too long lived":     {"exp": now + 3600},
		"not yet valid":      {"nbf": now + 120},
		"unlisted client":    {"client_id": "other-app", "azp": "other-app"},
		"mismatched client":  {"azp": "other-app"},
		"service account":    {"auth_time": nil},
		"unlisted service":   {"client_id": issuertest.Program, "azp": issuertest.Program, "auth_time": nil},
		"no subject":         {"sub": nil},
		"delegated":          {"act": map[string]string{"sub": bob}},
		"bound key":          {"cnf": map[string]string{"jkt": "x"}},
		"unrelated scope":    {"scope": "openid mesh.status.read"},
		"scope prefix":       {"scope": "openid shield.choices"},
		"scope as wildcard":  {"scope": "openid shield.*"},
		"path-like subject":  {"sub": "../" + alice},
		"upper-case subject": {"sub": strings.ToUpper(alice)},
	} {
		t.Run(name, func(t *testing.T) { everyCall(t, s, f.Token(t, "personal", alice, both, changes), ErrDenied) })
	}
	for name, token := range map[string]string{"empty": "", "not a token": "hello", "altered": good[:len(good)-8] + "AAAAAAAA", "oversized": good + strings.Repeat("A", 9000)} {
		t.Run(name, func(t *testing.T) { everyCall(t, s, token, ErrDenied) })
	}
	expect(t, s, good, metrics)
}

func TestReadPermissionCannotWriteAndWriteCannotRead(t *testing.T) {
	f, s := setup(t)
	reader, writer := f.token(alice, identity.ReadScope), f.token(alice, identity.WriteScope)
	_, digest, err := s.Explain(t.Context(), reader, metrics, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Allow(t.Context(), reader, metrics, digest); !errors.Is(err, ErrDenied) {
		t.Fatal("read permission recorded a choice", err)
	}
	if _, err := s.Allow(t.Context(), writer, metrics, digest); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Withdraw(t.Context(), reader); !errors.Is(err, ErrDenied) {
		t.Fatal("read permission withdrew a choice", err)
	}
	if _, err := s.View(t.Context(), writer); !errors.Is(err, ErrDenied) {
		t.Fatal("write permission read choices", err)
	}
	expect(t, s, reader, metrics)
}

func TestRevocationAndOutageStopEveryCall(t *testing.T) {
	f, s := setup(t)
	token, other := f.token(alice, both), f.token(alice, both)
	allow(t, s, token, metrics)

	f.Revoke(t, token)
	everyCall(t, s, token, ErrDenied)
	expect(t, s, other, metrics)

	// The same token worked a moment ago. An outage must not rely on that.
	f.SetDown(true)
	everyCall(t, s, other, ErrUnavailable)
	f.SetDown(false)
	before := f.CheckCount()
	expect(t, s, other, metrics)
	if f.CheckCount() != before+1 {
		t.Fatal("a call was answered without asking Identity")
	}
}

func TestAllowNeedsTheReviewedChange(t *testing.T) {
	f, s := setup(t)
	a, b := f.token(alice, both), f.token(bob, both)
	report, digest, err := s.Explain(t.Context(), a, metrics, true)
	if err != nil || !report.AllowedAfter {
		t.Fatal(report, err)
	}
	expect(t, s, a)
	_, other, _ := s.Explain(t.Context(), a, remote, true)
	for _, bad := range []string{strings.Repeat("0", 64), other, digest[:63]} {
		if _, err := s.Allow(t.Context(), a, metrics, bad); !errors.Is(err, ErrChanged) {
			t.Fatal("unreviewed change accepted", err)
		}
	}
	allow(t, s, a, remote)
	if _, err := s.Allow(t.Context(), a, metrics, digest); !errors.Is(err, ErrChanged) {
		t.Fatal("stale review accepted", err)
	}
	expect(t, s, b)
	for _, err := range []error{
		second(s.Allow(t.Context(), a, "private-name", digest)), second(s.Allow(t.Context(), a, metrics, "")),
		second(s.Withdraw(t.Context(), a, remote, "private-name")),
	} {
		if !errors.Is(err, ErrInvalid) || strings.Contains(err.Error(), "private-name") {
			t.Fatal("invalid purpose accepted or echoed", err)
		}
	}
	expect(t, s, a, remote)
}

func second[T any](_ T, err error) error { return err }

func TestConcurrentGrantsRecordOneReview(t *testing.T) {
	f, s := setup(t)
	token := f.token(alice, both)
	_, digest, err := s.Explain(t.Context(), token, metrics, true)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	results := make([]error, 6)
	for i := range results {
		wg.Add(1)
		go func() { defer wg.Done(); _, results[i] = s.Allow(t.Context(), token, metrics, digest) }()
	}
	wg.Wait()
	accepted := 0
	for _, err := range results {
		if err == nil {
			accepted++
		} else if !errors.Is(err, ErrChanged) {
			t.Fatal(err)
		}
	}
	if v := expect(t, s, token, metrics); accepted != 1 || v.Revision != 1 {
		t.Fatal("one review was used more than once", accepted, v)
	}
}

func TestStorageFailureIsNotAnAnswer(t *testing.T) {
	f, s := setup(t)
	token := f.token(alice, both)
	allow(t, s, token, metrics)
	files, err := filepath.Glob(filepath.Join(f.root, "instance-*.json"))
	if err != nil || len(files) != 1 {
		t.Fatal(files, err)
	}
	if strings.Contains(files[0], alice) {
		t.Fatal("file name reveals the person")
	}
	if err := os.WriteFile(files[0], []byte(`{"private-name":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	everyCall(t, s, token, ErrStorage)
	expect(t, s, f.token(bob, both))
}

func TestCanceledCallChangesNothing(t *testing.T) {
	f, s := setup(t)
	token := f.token(alice, both)
	allow(t, s, token, metrics)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := s.Withdraw(ctx, token); err == nil {
		t.Fatal("canceled call succeeded")
	}
	expect(t, s, token, metrics)
}

func TestConfigurationFailsAtStartup(t *testing.T) {
	f, _ := setup(t)
	good := identity.Config{Issuer: f.Space("personal"), Secret: issuertest.Secret, Clients: []string{issuertest.App}, Instance: "home", RootCAs: f.Roots()}
	for name, change := range map[string]func(*identity.Config){
		"no instance":     func(c *identity.Config) { c.Instance = "" },
		"no clients":      func(c *identity.Config) { c.Clients = nil },
		"empty client":    func(c *identity.Config) { c.Clients = []string{""} },
		"no secret":       func(c *identity.Config) { c.Secret = "" },
		"plain HTTP":      func(c *identity.Config) { c.Issuer = strings.Replace(c.Issuer, "https", "http", 1) },
		"trailing slash":  func(c *identity.Config) { c.Issuer += "/" },
		"untrusted roots": func(c *identity.Config) { c.RootCAs = nil },
	} {
		c := good
		change(&c)
		if _, err := identity.Connect(t.Context(), c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	c := good
	c.Instance = "Not Valid"
	connection, err := identity.Connect(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := New(connection, scoped.Directory{Root: f.root}); !errors.Is(err, identity.ErrConfiguration) {
		t.Fatal("invalid instance accepted or misreported", err)
	}
	if _, err := connection.Guard("shield.choices.admin"); err == nil {
		t.Fatal("unknown scope accepted")
	}
	if _, err := New(nil, scoped.Directory{Root: f.root}); err == nil {
		t.Fatal("missing connection accepted")
	}
}
