// Package identity connects GoreeShield to GoreeCloud Identity.
//
// It applies Identity's service access-token profile through Identity's own
// shared module, imported at an exact revision. Every check asks Identity whether the token is
// still live, because privacy choices are personal data. Development only: no
// real issuer, client or credential is configured.
package identity

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/GoreeCloud/identity/integrations/oidc/accesstoken"

	"github.com/GoreeCloud/goreeshield/internal/authz"
)

// Names approved by the founder on December 22, 2026.
const (
	Audience   = "shield-api"
	ReadScope  = "shield.choices.read"
	WriteScope = "shield.choices.write"
)

// ConsentScope lets a listed service ask, for the person it is serving, whether
// that person allowed one purpose. Proposed on December 23, 2026; it is not
// registered until the founder approves it.
const ConsentScope = "shield.consent.read"

var ErrConfiguration = errors.New("invalid GoreeShield identity configuration")

// Config comes from the operator. Nothing in it may be derived from a request.
type Config struct {
	Issuer   string                 // Exact issuer of the one Identity Space this instance serves.
	Key      *accesstoken.ClientKey // Proves to Identity that this is shield-api.
	Clients  []string               // Apps allowed to call on behalf of a signed-in person.
	Instance string                 // This GoreeShield deployment.
	Services map[string][]string    // Optional. Services that may ask about a purpose, and which purposes.
	RootCAs  *x509.CertPool         // Nil uses the system roots.
}

type liveVerifier interface {
	VerifyOnline(ctx context.Context, token, scope string) (accesstoken.Principal, error)
}

// Connection verifies people for one Identity Space and one instance.
type Connection struct {
	live             liveVerifier
	issuer, instance string
	services         map[string][]string
	now              func() time.Time
}

// Connect reads the issuer's metadata. No client is registered as a program
// acting for itself, so the verifier refuses service accounts: a privacy choice
// belongs to a person. A service may only ask for a person, with a token that
// Identity exchanged for that person's own.
func Connect(ctx context.Context, c Config) (*Connection, error) {
	if c.Key == nil || c.Instance == "" || len(c.Clients) == 0 {
		return nil, ErrConfiguration
	}
	callers := map[string]accesstoken.CallerType{}
	for _, id := range c.Clients {
		callers[id] = accesstoken.Person
	}
	for id, purposes := range c.Services {
		if _, taken := callers[id]; taken || !strings.HasSuffix(id, "-api") || id == Audience || len(purposes) == 0 {
			return nil, ErrConfiguration
		}
		callers[id] = accesstoken.Intermediary
	}
	live, err := accesstoken.Connect(ctx, accesstoken.Config{Issuer: c.Issuer, Audience: Audience, Key: c.Key, Callers: callers, RootCAs: c.RootCAs})
	if errors.Is(err, accesstoken.ErrConfiguration) {
		return nil, ErrConfiguration
	}
	if err != nil {
		return nil, authz.ErrUnavailable
	}
	return &Connection{live: live, issuer: c.Issuer, instance: c.Instance, services: c.Services, now: time.Now}, nil
}

// Services returns the services that may ask, and the purposes each may name.
func (c *Connection) Services() map[string][]string { return c.services }

// Instance is the deployment that this connection's claims are bound to.
func (c *Connection) Instance() string { return c.instance }

// Tenant names an Identity Space. It is derived from the issuer rather than
// configured, so two Spaces can never be given one name by mistake.
func Tenant(issuer string) string {
	sum := sha256.Sum256([]byte("goreeshield/identity-space/v1\x00" + issuer))
	return "space-" + hex.EncodeToString(sum[:])[:48]
}

// Guard returns a check that is good for exactly one scope. A guard for reading
// never vouches for writing, even when the token would allow both.
func (c *Connection) Guard(scope string) (authz.Guard, error) {
	if c == nil || c.live == nil || (scope != ReadScope && scope != WriteScope && scope != ConsentScope) {
		return authz.Guard{}, ErrConfiguration
	}
	return authz.Guard{Verifier: scoped{c, scope}, ExpectedIssuer: c.issuer, ExpectedAudience: Audience, Now: c.now}, nil
}

type scoped struct {
	*Connection
	scope string
}

// Verify implements authz.Verifier. Errors never carry token data.
func (s scoped) Verify(ctx context.Context, token string) (authz.Claims, error) {
	p, err := s.live.VerifyOnline(ctx, token, s.scope)
	var denied *accesstoken.Denied
	if errors.As(err, &denied) && denied.Code == accesstoken.Unavailable {
		return authz.Claims{}, authz.ErrUnavailable
	}
	if err != nil || p.Issuer != s.issuer || p.CallerType != accesstoken.Person || !slices.Contains(p.Scopes, s.scope) {
		return authz.Claims{}, authz.ErrDenied
	}
	// A service asks about one purpose and nothing else. It can never read or
	// change choices, and a person's app never asks in a service's place.
	service := ""
	if p.Intermediary {
		service = p.ClientID
	}
	if p.Intermediary != (s.scope == ConsentScope) || p.Intermediary && len(p.Scopes) != 1 {
		return authz.Claims{}, authz.ErrDenied
	}
	return authz.Claims{
		Service: service, Instance: s.instance, Issuer: p.Issuer, Audience: Audience,
		Subject: p.Subject, Tenant: Tenant(p.Issuer), Scopes: []string{s.scope},
		// The verifier has already checked the token's start time. These claims
		// hold from the moment Identity confirmed the token was live.
		NotBefore: s.now().UTC(), ExpiresAt: p.ExpiresAt,
	}, nil
}
