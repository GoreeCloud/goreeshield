//go:build linux

package scoped

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/GoreeCloud/goreeshield/internal/authz"
	"github.com/GoreeCloud/goreeshield/internal/choices"
)

type instanceVerifier struct{ claims authz.Claims }

func (v instanceVerifier) Verify(_ context.Context, credential string) (authz.Claims, error) {
	if credential != "synthetic-only" {
		return authz.Claims{}, authz.ErrDenied
	}
	return v.claims, nil
}

func TestInstanceConsentIsIndependentAndRevisionBound(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	d := Directory{Root: filepath.Join(t.TempDir(), "private")}
	a, err := d.StoreInstance("instance-a", "tenant-one", "subject-one")
	if err != nil {
		t.Fatal(err)
	}
	b, err := d.StoreInstance("instance-b", "tenant-one", "subject-one")
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := d.Store("tenant-one", "subject-one")
	if err != nil || a.Path == b.Path || a.Path == legacy.Path || b.Path == legacy.Path {
		t.Fatal("instance and legacy stores must be distinct")
	}
	grant := func(s *choices.State) error { return s.Grant(instancePurpose, instanceNotice, true, now) }
	if err := legacy.Update(grant); err != nil {
		t.Fatal(err)
	}
	claims := authz.Claims{
		Instance: "instance-a", Tenant: "tenant-one", Subject: "subject-one",
		Issuer: "fixture-issuer", Audience: "fixture-audience",
		Scopes: []string{instanceScope}, NotBefore: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour),
	}
	guard := authz.Guard{Verifier: instanceVerifier{claims}, ExpectedIssuer: claims.Issuer,
		ExpectedAudience: claims.Audience, Now: func() time.Time { return now }}
	gateA, err := NewInstanceGate("instance-a", guard, d)
	if err != nil {
		t.Fatal(err)
	}
	gateB, err := NewInstanceGate("instance-b", guard, d)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	check := func(g *InstanceGate, revision uint64) error {
		return g.Check(ctx, "synthetic-only", "tenant-one", "subject-one", revision)
	}
	if !errors.Is(check(gateA, 1), ErrInstanceDenied) {
		t.Fatal("legacy consent leaked into instance")
	}
	if err := a.Update(grant); err != nil {
		t.Fatal(err)
	}
	if err := check(gateA, 1); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(check(gateB, 1), ErrInstanceDenied) {
		t.Fatal("foreign verified instance admitted")
	}
	claims.Instance = "instance-b"
	guard.Verifier = instanceVerifier{claims}
	gateB, err = NewInstanceGate("instance-b", guard, d)
	if err != nil || !errors.Is(check(gateB, 1), ErrInstanceDenied) {
		t.Fatal("consent leaked across instances")
	}
	if err := b.Update(grant); err != nil {
		t.Fatal(err)
	}
	if err := check(gateB, 1); err != nil {
		t.Fatal(err)
	}
	if err := a.Update(func(s *choices.State) error { return s.Withdraw(instancePurpose, now.Add(time.Second)) }); err != nil {
		t.Fatal(err)
	}
	for _, rev := range []uint64{0, 1, 2, 3} {
		if !errors.Is(check(gateA, rev), ErrInstanceDenied) {
			t.Fatal("withdrawn or stale consent admitted")
		}
	}
	if err := check(gateB, 1); err != nil {
		t.Fatal("withdrawal affected independent instance", err)
	}
	if guard.CheckTenant(ctx, "synthetic-only", "tenant-one", "subject-one", instanceScope) == nil {
		t.Fatal("instance claim downgraded to legacy scope")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if !errors.Is(gateB.Check(canceled, "synthetic-only", "tenant-one", "subject-one", 1), ErrInstanceDenied) {
		t.Fatal("canceled request admitted")
	}
	if _, err := NewInstanceGate("", guard, d); err == nil {
		t.Fatal("missing instance admitted")
	}
}
