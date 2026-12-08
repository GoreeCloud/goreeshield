//go:build linux

package observation

import (
	"context"
	"testing"
	"time"

	"github.com/GoreeCloud/goreeshield/internal/choices"
)

func TestCatalogProjectionRequiresCurrentChoice(t *testing.T) {
	g, r, now := catalogFixture(t)
	ctx := context.Background()
	if got, err := g.ProjectCatalog(ctx, "fixture", r, CatalogReady); got != "" || err != ErrDenied {
		t.Fatal("projection before consent")
	}
	store, err := g.Directory.Store(r.Tenant, r.Subject)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Update(func(s *choices.State) error { return s.Grant(CatalogPurpose, CatalogNotice, true, now) }); err != nil {
		t.Fatal(err)
	}
	for _, status := range []CatalogStatus{CatalogReady, CatalogUnknown} {
		if got, err := g.ProjectCatalog(ctx, "fixture", r, status); got != status || err != nil {
			t.Fatal("valid projection denied")
		}
	}
	if got, err := g.ProjectCatalog(ctx, "fixture", r, "private raw command"); got != "" || err != ErrDenied {
		t.Fatal("unbounded status projected")
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if got, err := g.ProjectCatalog(cancelled, "fixture", r, CatalogReady); got != "" || err != ErrDenied {
		t.Fatal("cancelled projection allowed")
	}
	if err := store.Update(func(s *choices.State) error { return s.Withdraw(CatalogPurpose, now.Add(time.Second)) }); err != nil {
		t.Fatal(err)
	}
	for _, rev := range []uint64{1, 2} {
		r.Revision = rev
		if got, err := g.ProjectCatalog(ctx, "fixture", r, CatalogReady); got != "" || err != ErrDenied {
			t.Fatal("withdrawn choice projected")
		}
	}
}
