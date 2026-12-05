//go:build linux

package observation

import (
	"context"
	"testing"
	"time"

	"github.com/GoreeCloud/goreeshield/internal/authz"
	"github.com/GoreeCloud/goreeshield/internal/choices"
)

func catalogFixture(t *testing.T) (Gate, Request, time.Time) {
	g, r, now := fixture(t)
	original := g.Guard.Verifier
	g.Guard.Verifier = verifier(func(ctx context.Context, credential string) (authz.Claims, error) {
		c, err := original.Verify(ctx, credential)
		c.Scopes = []string{CatalogScope}
		return c, err
	})
	r.Kind, r.Resource = "catalog-status", CatalogResource
	r.Purpose, r.Notice, r.Recipient, r.Retention, r.Data = CatalogPurpose, CatalogNotice, CatalogRecipient, CatalogRetention, CatalogData
	return g, r, now
}

func TestCatalogPrivacyExactPurposeAndRevision(t *testing.T) {
	g, r, now := catalogFixture(t)
	ctx := context.Background()
	if g.CheckCatalog(ctx, "fixture", r) != ErrDenied {
		t.Fatal("missing choice allowed")
	}
	store, err := g.Directory.Store(r.Tenant, r.Subject)
	if err != nil {
		t.Fatal(err)
	}
	update := func(f func(*choices.State) error) {
		t.Helper()
		if err := store.Update(f); err != nil {
			t.Fatal(err)
		}
	}
	update(func(s *choices.State) error { return s.Grant(Purpose, Notice, true, now) })
	if g.CheckCatalog(ctx, "fixture", r) != ErrDenied {
		t.Fatal("unrelated Containers consent allowed")
	}
	update(func(s *choices.State) error {
		return s.Grant(CatalogPurpose, CatalogNotice, true, now.Add(time.Second))
	})
	r.Revision = 2
	if err := g.CheckCatalog(ctx, "fixture", r); err != nil {
		t.Fatal(err)
	}
	if g.Check(ctx, "fixture", r) != ErrDenied {
		t.Fatal("catalog scope accepted by Containers gate")
	}
	update(func(s *choices.State) error { return s.Withdraw(CatalogPurpose, now.Add(2*time.Second)) })
	if g.CheckCatalog(ctx, "fixture", r) != ErrDenied {
		t.Fatal("withdrawn revision allowed")
	}
	r.Revision = 3
	if g.CheckCatalog(ctx, "fixture", r) != ErrDenied {
		t.Fatal("withdrawn choice allowed")
	}
	update(func(s *choices.State) error {
		return s.Grant(CatalogPurpose, CatalogNotice, true, now.Add(3*time.Second))
	})
	if g.CheckCatalog(ctx, "fixture", r) != ErrDenied {
		t.Fatal("stale revision revived")
	}
	r.Revision = 4
	if err := g.CheckCatalog(ctx, "fixture", r); err != nil {
		t.Fatal(err)
	}
}

func TestCatalogPrivacyRejectsWrongScopeAndProcessing(t *testing.T) {
	g, r, now := catalogFixture(t)
	ctx := context.Background()
	store, err := g.Directory.Store(r.Tenant, r.Subject)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Update(func(s *choices.State) error { return s.Grant(CatalogPurpose, CatalogNotice, true, now) }); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*Request){
		func(r *Request) { r.Tenant = "tenant-two" },
		func(r *Request) { r.Subject = "subject-two" },
		func(r *Request) { r.Kind = "native-session" },
		func(r *Request) { r.Resource = "other-catalog" },
		func(r *Request) { r.Host = "../private" },
		func(r *Request) { r.RequestID = "" },
		func(r *Request) { r.Purpose = Purpose },
		func(r *Request) { r.Notice = "0" },
		func(r *Request) { r.Recipient = "external" },
		func(r *Request) { r.Retention = "forever" },
		func(r *Request) { r.Data = "real-catalog" },
		func(r *Request) { r.Revision = 0 },
	} {
		bad := r
		mutate(&bad)
		if g.CheckCatalog(ctx, "fixture", bad) != ErrDenied {
			t.Fatal("invalid processing allowed")
		}
	}
	if g.CheckCatalog(ctx, "wrong", r) != ErrDenied {
		t.Fatal("wrong identity allowed")
	}
	container, _, _ := fixture(t)
	g.Guard = container.Guard
	if g.CheckCatalog(ctx, "fixture", r) != ErrDenied {
		t.Fatal("unrelated scope allowed")
	}
	g.Guard.Verifier = nil
	if g.CheckCatalog(ctx, "fixture", r) != ErrDenied {
		t.Fatal("missing verifier allowed")
	}
}
