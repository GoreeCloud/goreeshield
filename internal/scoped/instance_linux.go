//go:build linux

package scoped

import (
	"context"
	"errors"

	"github.com/GoreeCloud/goreeshield/internal/authz"
)

const instanceScope = "privacy.synthetic.instance.metrics"
const instancePurpose = "demo-local-metrics"
const instanceNotice = "1"

var ErrInstanceDenied = errors.New("instance privacy permission unavailable")

// InstanceGate is a synthetic, fixed local check. The trusted host supplies
// the instance, not the requester. No payload, network or side effect is
// admitted by this decision; a real source needs its own atomic enforcement.
type InstanceGate struct {
	instance  string
	guard     authz.Guard
	directory Directory
}

func NewInstanceGate(instance string, guard authz.Guard, directory Directory) (*InstanceGate, error) {
	if !validateID(instance) {
		return nil, ErrInstanceDenied
	}
	return &InstanceGate{instance: instance, guard: guard, directory: directory}, nil
}

func (g *InstanceGate) Check(ctx context.Context, credential, tenant, subject string, revision uint64) error {
	if g == nil || ctx == nil || ctx.Err() != nil || revision == 0 ||
		!validateID(tenant) || !validateID(subject) {
		return ErrInstanceDenied
	}
	if g.guard.CheckInstance(ctx, credential, g.instance, tenant, subject, instanceScope) != nil {
		return ErrInstanceDenied
	}
	store, err := g.directory.StoreInstance(g.instance, tenant, subject)
	if err != nil {
		return ErrInstanceDenied
	}
	allowed, err := store.WithMatchingRevision(instancePurpose, instanceNotice, revision, func() error { return ctx.Err() })
	if err != nil || !allowed || ctx.Err() != nil {
		return ErrInstanceDenied
	}
	return nil
}
