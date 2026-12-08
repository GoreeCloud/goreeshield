//go:build linux

package observation

import (
	"context"
	"testing"
	"time"

	"github.com/GoreeCloud/goreeshield/internal/choices"
)

func TestContainerProjectionIsBoundedAndConsentScoped(t *testing.T) {
	g, r, now := fixture(t)
	ctx := context.Background()
	counts := ContainerCounts{Expected: 3, Running: 2, Stopped: 1}
	if got, err := g.ProjectContainerCounts(ctx, "fixture", r, counts); got != (ContainerCounts{}) || err != ErrDenied {
		t.Fatal("projection before consent")
	}
	store, err := g.Directory.Store(r.Tenant, r.Subject)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Update(func(s *choices.State) error { return s.Grant(Purpose, Notice, true, now) }); err != nil {
		t.Fatal(err)
	}
	if got, err := g.ProjectContainerCounts(ctx, "fixture", r, counts); got != counts || err != nil {
		t.Fatal("valid counts denied")
	}
	for _, invalid := range []ContainerCounts{{Expected: 1, Running: 2}, {Expected: 3, Running: 1}, {Expected: MaxSyntheticCount + 1, Stopped: MaxSyntheticCount + 1}} {
		if got, err := g.ProjectContainerCounts(ctx, "fixture", r, invalid); got != (ContainerCounts{}) || err != ErrDenied {
			t.Fatal("invalid counts projected")
		}
	}
	if err := store.Update(func(s *choices.State) error { return s.Withdraw(Purpose, now.Add(time.Second)) }); err != nil {
		t.Fatal(err)
	}
	if got, err := g.ProjectContainerCounts(ctx, "fixture", r, counts); got != (ContainerCounts{}) || err != ErrDenied {
		t.Fatal("stale consent projected")
	}
}
