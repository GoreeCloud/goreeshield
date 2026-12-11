//go:build linux

package scoped

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/GoreeCloud/goreeshield/internal/authz"
	"github.com/GoreeCloud/goreeshield/internal/choices"
)

func TestDecisionReceiptMinimizationAndTruthfulOutcome(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	dir := Directory{Root: filepath.Join(t.TempDir(), "private")}
	store, err := dir.StoreInstance("instance-private", "tenant-private", "subject-private")
	if err != nil {
		t.Fatal(err)
	}
	claims := authz.Claims{Instance: "instance-private", Tenant: "tenant-private", Subject: "subject-private",
		Issuer: "issuer-private", Audience: "audience-private", Scopes: []string{instanceScope},
		NotBefore: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour)}
	guard := authz.Guard{Verifier: instanceVerifier{claims}, ExpectedIssuer: claims.Issuer,
		ExpectedAudience: claims.Audience, Now: func() time.Time { return now }}
	gate, err := NewInstanceGate(claims.Instance, guard, dir)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	encode := func(r DecisionReceipt) string {
		t.Helper()
		raw, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		for _, forbidden := range []string{claims.Instance, claims.Tenant, claims.Subject, claims.Issuer,
			claims.Audience, "synthetic-only", store.Path} {
			if strings.Contains(string(raw), forbidden) {
				t.Fatal("private value exposed")
			}
		}
		if !r.SyntheticOnly || r.SourceEffectObserved || r.WithdrawalCompletionVerified ||
			r.SignerAuthenticated || r.ProcessingAuthorized || r.ProductionAuthorized {
			t.Fatal("receipt overstated assurance")
		}
		return string(raw)
	}
	denied, err := gate.CheckReceipt(ctx, "synthetic-only", claims.Tenant, claims.Subject, 1)
	if !errors.Is(err, ErrInstanceDenied) || denied.ConsentCheckMatched ||
		denied.MatchedRevision != 0 || denied.Decision != "refused" {
		t.Fatal("default denial missing")
	}
	canonical := encode(denied)
	if strings.Contains(canonical, "matched_revision") {
		t.Fatal("denial exposed revision")
	}
	if err := store.Update(func(s *choices.State) error { return s.Grant(instancePurpose, instanceNotice, true, now) }); err != nil {
		t.Fatal(err)
	}
	allowed, err := gate.CheckReceipt(ctx, "synthetic-only", claims.Tenant, claims.Subject, 1)
	if err != nil || !allowed.ConsentCheckMatched || allowed.Decision != "consent-check-matched" || allowed.MatchedRevision != 1 {
		t.Fatal("valid check missing")
	}
	encode(allowed)
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	foreign, err := NewInstanceGate("instance-foreign", guard, dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		gate                        *InstanceGate
		ctx                         context.Context
		credential, tenant, subject string
		revision                    uint64
	}{
		{gate, ctx, "bad-credential", claims.Tenant, claims.Subject, 1},
		{gate, ctx, "synthetic-only", "other-tenant", claims.Subject, 1},
		{gate, ctx, "synthetic-only", claims.Tenant, "other-subject", 1},
		{gate, ctx, "synthetic-only", claims.Tenant, claims.Subject, 2},
		{foreign, ctx, "synthetic-only", claims.Tenant, claims.Subject, 1},
		{gate, canceled, "synthetic-only", claims.Tenant, claims.Subject, 1},
		{nil, ctx, "synthetic-only", claims.Tenant, claims.Subject, 1},
		{gate, nil, "synthetic-only", claims.Tenant, claims.Subject, 1},
	} {
		r, err := c.gate.CheckReceipt(c.ctx, c.credential, c.tenant, c.subject, c.revision)
		if !errors.Is(err, ErrInstanceDenied) || encode(r) != canonical {
			t.Fatal("refusal differs or leaks state")
		}
	}
	if err := store.Update(func(s *choices.State) error { return s.Withdraw(instancePurpose, now.Add(time.Second)) }); err != nil {
		t.Fatal(err)
	}
	r, err := gate.CheckReceipt(ctx, "synthetic-only", claims.Tenant, claims.Subject, 1)
	if !errors.Is(err, ErrInstanceDenied) || encode(r) != canonical {
		t.Fatal("withdrawal not reflected in new check")
	}
	if !allowed.ConsentCheckMatched || allowed.ProcessingAuthorized {
		t.Fatal("old observation treated as grant")
	}
}
