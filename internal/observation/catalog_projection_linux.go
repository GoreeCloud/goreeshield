//go:build linux

package observation

import "context"

// CatalogStatus is an intentionally closed, fictional status vocabulary.
// No command text, host identifiers, payloads or credential data are returned.
type CatalogStatus string

const (
	CatalogReady   CatalogStatus = "ready"
	CatalogUnknown CatalogStatus = "unknown"
)

// ProjectCatalog produces only a fixed synthetic status under the matching
// local choice lock. It does not retrieve a catalog, perform I/O or provide
// a reusable authorization. A caller must not treat a returned status as
// permission for any subsequent disclosure or remote operation.
func (g Gate) ProjectCatalog(ctx context.Context, credential string, r Request, status CatalogStatus) (CatalogStatus, error) {
	if status != CatalogReady && status != CatalogUnknown {
		return "", ErrDenied
	}
	var result CatalogStatus
	err := g.check(ctx, credential, r, "catalog-status", CatalogResource, CatalogPurpose, CatalogScope, CatalogNotice, CatalogRecipient, CatalogRetention, CatalogData, func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		result = status
		return nil
	})
	if err != nil {
		return "", ErrDenied
	}
	return result, nil
}
