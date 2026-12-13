//go:build linux

// Package observation contains a development-only privacy decision boundary.
// It does not retrieve observations, grant host access, or publish data.
package observation

import (
	"context"
	"errors"
	"regexp"

	"github.com/GoreeCloud/goreeshield/internal/authz"
	"github.com/GoreeCloud/goreeshield/internal/scoped"
)

const Purpose = "demo-containers-native-observation"
const Scope = "privacy.synthetic.containers.read"
const Notice = "1"
const Recipient = "local-development-management-fixture"
const Retention = "none"
const Data = "aggregate-native-session-counts"

var ErrDenied = errors.New("observation privacy permission unavailable")
var identifier = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")

// Request contains a trusted host/resource binding and an exact proposed
// processing purpose, not payload data or an authoritative identity claim.
type Request struct {
	Tenant, Subject, Host, Kind, Resource, RequestID string
	Purpose, Notice, Recipient, Retention, Data      string
	Revision                                         uint64
}

type Gate struct {
	Guard     authz.Guard
	Directory scoped.Directory
}

// Check reuses the existing tenant-bound verifier and locked choice revision
// check. Call again before disclosure; a successful check alone does not
// close a subsequent revocation race or authorize remote processing.
func (g Gate) Check(ctx context.Context, credential string, r Request) error {
	if ctx == nil || ctx.Err() != nil || r.Kind != "native-session" ||
		!identifier.MatchString(r.Host) || !identifier.MatchString(r.Resource) ||
		!identifier.MatchString(r.RequestID) || r.Purpose != Purpose || r.Notice != Notice ||
		r.Recipient != Recipient || r.Retention != Retention || r.Data != Data || r.Revision == 0 {
		return ErrDenied
	}
	if g.Guard.CheckTenant(ctx, credential, r.Tenant, r.Subject, Scope) != nil {
		return ErrDenied
	}
	store, err := g.Directory.Store(r.Tenant, r.Subject)
	if err != nil {
		return ErrDenied
	}
	allowed, err := store.WithMatchingRevision(Purpose, Notice, r.Revision, func() error { return ctx.Err() })
	if err != nil || !allowed || ctx.Err() != nil {
		return ErrDenied
	}
	return nil
}
