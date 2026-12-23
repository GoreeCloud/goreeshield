// Package authz defines the fail-closed boundary between a privacy decision and
// whoever verified the caller. internal/identity supplies the GoreeCloud
// Identity verifier. No production issuer is configured.
package authz

import (
	"context"
	"errors"
	"time"
)

var ErrDenied = errors.New("identity authorization unavailable or denied")

// ErrUnavailable means no answer could be obtained. It is still a refusal; it
// only lets a caller say "try again later" instead of "not allowed".
var ErrUnavailable = errors.New("identity verification unavailable")

// Claims must come from a trusted verifier, never a request-body assertion.
// This struct is not itself cryptographic proof or an authorization token.
type Claims struct {
	Instance string
	Issuer   string
	Audience string
	Subject  string
	Tenant   string
	// Service is set when a service asks for the person, and empty when the
	// person's own app does.
	Service   string
	Scopes    []string
	NotBefore time.Time
	ExpiresAt time.Time
}

// Verifier establishes who is calling. internal/identity implements it with the
// service access-token profile. Test fixtures are never real authentication.
type Verifier interface {
	Verify(ctx context.Context, opaqueCredential string) (Claims, error)
}

type Guard struct {
	Verifier         Verifier
	ExpectedIssuer   string
	ExpectedAudience string
	Now              func() time.Time
}

// Check denies by default unless a trusted verifier returns exact matching
// issuer, audience, subject, scope and a valid time window. No delegation,
// wildcard scope, or multi-subject authority exists in this experiment.
func (g Guard) Check(ctx context.Context, credential, subject, requiredScope string) error {
	return g.check(ctx, credential, "", "", subject, requiredScope)
}

// CheckTenant binds a synthetic request to BOTH a trusted tenant claim and
// subject. The verifier is called exactly once. This is not token validation:
// no real GoreeCloud Identity verifier is shipped or configured.
func (g Guard) CheckTenant(ctx context.Context, credential, tenant, subject, requiredScope string) error {
	if tenant == "" {
		return ErrDenied
	}
	return g.check(ctx, credential, "", tenant, subject, requiredScope)
}

// CheckInstance additionally binds the verified claims to the server-owned
// deployment identifier. Legacy checks cannot accept instance-bound claims.
func (g Guard) CheckInstance(ctx context.Context, credential, instance, tenant, subject, requiredScope string) error {
	if instance == "" || tenant == "" {
		return ErrDenied
	}
	return g.check(ctx, credential, instance, tenant, subject, requiredScope)
}

// Identify verifies the caller and returns who they are, for operations on the
// caller's OWN records. The person comes only from the verifier, so a request
// has no way to name somebody else.
func (g Guard) Identify(ctx context.Context, credential, instance, requiredScope string) (Claims, error) {
	if ctx == nil || ctx.Err() != nil || g.Verifier == nil || g.ExpectedIssuer == "" || g.ExpectedAudience == "" ||
		credential == "" || instance == "" || requiredScope == "" {
		return Claims{}, ErrDenied
	}
	claims, err := g.Verifier.Verify(ctx, credential)
	if errors.Is(err, ErrUnavailable) {
		return Claims{}, ErrUnavailable
	}
	if err != nil || ctx.Err() != nil || claims.Subject == "" || claims.Tenant == "" ||
		g.match(claims, instance, claims.Tenant, claims.Subject, requiredScope) != nil {
		return Claims{}, ErrDenied
	}
	return claims, nil
}

func (g Guard) check(ctx context.Context, credential, instance, tenant, subject, requiredScope string) error {
	if ctx == nil || ctx.Err() != nil {
		return ErrDenied
	}
	if g.Verifier == nil || g.ExpectedIssuer == "" || g.ExpectedAudience == "" ||
		credential == "" || subject == "" || requiredScope == "" {
		return ErrDenied
	}
	claims, err := g.Verifier.Verify(ctx, credential)
	if err != nil || ctx.Err() != nil {
		return ErrDenied
	}
	return g.match(claims, instance, tenant, subject, requiredScope)
}

func (g Guard) match(claims Claims, instance, tenant, subject, requiredScope string) error {
	now := time.Now().UTC()
	if g.Now != nil {
		now = g.Now().UTC()
	}
	if now.IsZero() || claims.Issuer != g.ExpectedIssuer ||
		claims.Audience != g.ExpectedAudience || claims.Subject != subject || claims.Instance != instance ||
		(tenant != "" && claims.Tenant != tenant) ||
		claims.NotBefore.IsZero() || claims.ExpiresAt.IsZero() ||
		now.Before(claims.NotBefore) || !now.Before(claims.ExpiresAt) {
		return ErrDenied
	}
	for _, scope := range claims.Scopes {
		if scope == requiredScope {
			return nil
		}
	}
	return ErrDenied
}
