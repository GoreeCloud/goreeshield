//go:build linux

package observation

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/GoreeCloud/goreeshield/internal/authz"
	"github.com/GoreeCloud/goreeshield/internal/choices"
	"github.com/GoreeCloud/goreeshield/internal/scoped"
)

type verifier func(context.Context, string) (authz.Claims, error)

func (v verifier) Verify(c context.Context, s string) (authz.Claims, error) { return v(c, s) }

func fixture(t *testing.T) (Gate, Request, time.Time) {
	t.Helper()
	now := time.Now()
	g := Gate{Directory: scoped.Directory{Root: filepath.Join(t.TempDir(), "scoped")}, Guard: authz.Guard{
		ExpectedIssuer: "fixture-issuer", ExpectedAudience: "fixture-privacy", Now: func() time.Time { return now },
		Verifier: verifier(func(_ context.Context, credential string) (authz.Claims, error) {
			if credential != "fixture" {
				return authz.Claims{}, errors.New("private")
			}
			return authz.Claims{Issuer: "fixture-issuer", Audience: "fixture-privacy", Tenant: "tenant-one", Subject: "subject-one", Scopes: []string{Scope}, NotBefore: now.Add(-time.Minute), ExpiresAt: now.Add(time.Minute)}, nil
		}),
	}}
	r := Request{Tenant: "tenant-one", Subject: "subject-one", Host: "laptop", Kind: "native-session", Resource: "session-a", RequestID: "request-a", Purpose: Purpose, Notice: Notice, Recipient: Recipient, Retention: Retention, Data: Data, Revision: 1}
	return g, r, now
}
func TestObservationPrivacyPurposeAndWithdrawal(t *testing.T) {
	g, r, now := fixture(t)
	ctx := context.Background()
	if g.Check(ctx, "fixture", r) != ErrDenied {
		t.Fatal("missing choice allowed")
	}
	store, e := g.Directory.Store(r.Tenant, r.Subject)
	if e != nil {
		t.Fatal(e)
	}
	if e = store.Update(func(s *choices.State) error { return s.Grant(Purpose, Notice, true, now) }); e != nil {
		t.Fatal(e)
	}
	if e = g.Check(ctx, "fixture", r); e != nil {
		t.Fatal(e)
	}
	if e = store.Update(func(s *choices.State) error { return s.Withdraw(Purpose, now.Add(time.Second)) }); e != nil {
		t.Fatal(e)
	}
	if g.Check(ctx, "fixture", r) != ErrDenied {
		t.Fatal("stale grant allowed")
	}
	r.Revision = 2
	if g.Check(ctx, "fixture", r) != ErrDenied {
		t.Fatal("withdrawal allowed")
	}
	if e = store.Update(func(s *choices.State) error { return s.Grant(Purpose, Notice, true, now.Add(2*time.Second)) }); e != nil {
		t.Fatal(e)
	}
	if g.Check(ctx, "fixture", r) != ErrDenied {
		t.Fatal("old revision revived")
	}
	r.Revision = 3
	if e = g.Check(ctx, "fixture", r); e != nil {
		t.Fatal(e)
	}
}
func TestObservationPrivacyRejectsWrongProcessing(t *testing.T) {
	g, r, now := fixture(t)
	ctx := context.Background()
	store, e := g.Directory.Store(r.Tenant, r.Subject)
	if e != nil {
		t.Fatal(e)
	}
	if e = store.Update(func(s *choices.State) error { return s.Grant(Purpose, Notice, true, now) }); e != nil {
		t.Fatal(e)
	}
	for _, mutate := range []func(*Request){
		func(r *Request) { r.Tenant = "tenant-two" }, func(r *Request) { r.Subject = "subject-two" },
		func(r *Request) { r.Kind = "host-inventory" }, func(r *Request) { r.Host = "../private" },
		func(r *Request) { r.Resource = "" }, func(r *Request) { r.RequestID = "" },
		func(r *Request) { r.Purpose = "demo-local-metrics" }, func(r *Request) { r.Notice = "0" },
		func(r *Request) { r.Recipient = "external" }, func(r *Request) { r.Retention = "forever" },
		func(r *Request) { r.Data = "raw-logs" }, func(r *Request) { r.Revision = 0 },
	} {
		bad := r
		mutate(&bad)
		if g.Check(ctx, "fixture", bad) != ErrDenied {
			t.Fatal("invalid processing allowed")
		}
	}
	if g.Check(ctx, "wrong", r) != ErrDenied {
		t.Fatal("wrong identity allowed")
	}
	g.Guard.Verifier = nil
	if g.Check(ctx, "fixture", r) != ErrDenied {
		t.Fatal("missing verifier allowed")
	}
	c, cancel := context.WithCancel(ctx)
	cancel()
	if g.Check(c, "fixture", r) != ErrDenied {
		t.Fatal("cancelled read allowed")
	}
}
