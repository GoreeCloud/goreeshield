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

const CatalogPurpose = "synthetic-catalog-status-qualification"
const CatalogScope = "privacy.synthetic.cli-library.status.read"
const CatalogNotice = "1"
const CatalogRecipient = "local-development-mesh-fixture"
const CatalogRetention = "no-raw-response-retention"
const CatalogData = "fictional-command-catalog"
const CatalogResource = "cli-library-status"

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
	return g.check(ctx, credential, r, "native-session", "", Purpose, Scope, Notice, Recipient, Retention, Data, func() error { return ctx.Err() })
}

// CheckCatalog reuses the same tenant and revision gate for one distinct
// fictional catalog status purpose. It does not permit catalog retrieval.
func (g Gate) CheckCatalog(ctx context.Context, credential string, r Request) error {
	return g.check(ctx, credential, r, "catalog-status", CatalogResource, CatalogPurpose, CatalogScope, CatalogNotice, CatalogRecipient, CatalogRetention, CatalogData, func() error { return ctx.Err() })
}

func (g Gate) check(ctx context.Context, credential string, r Request, kind, resource, purpose, scope, notice, recipient, retention, data string, action func() error) error {
	if ctx == nil || ctx.Err() != nil || r.Kind != kind || (resource != "" && r.Resource != resource) ||
		!identifier.MatchString(r.Host) || !identifier.MatchString(r.Resource) ||
		!identifier.MatchString(r.RequestID) || r.Purpose != purpose || r.Notice != notice ||
		r.Recipient != recipient || r.Retention != retention || r.Data != data || r.Revision == 0 {
		return ErrDenied
	}
	if g.Guard.CheckTenant(ctx, credential, r.Tenant, r.Subject, scope) != nil {
		return ErrDenied
	}
	store, err := g.Directory.Store(r.Tenant, r.Subject)
	if err != nil {
		return ErrDenied
	}
	allowed, err := store.WithMatchingRevision(purpose, notice, r.Revision, action)
	if err != nil || !allowed || ctx.Err() != nil {
		return ErrDenied
	}
	return nil
}
