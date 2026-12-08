//go:build linux

package observation

import "context"

const MaxSyntheticCount uint32 = 10000

// ContainerCounts contains only the three declared synthetic aggregate counts.
// It cannot carry session names, individual workload information or raw logs.
type ContainerCounts struct {
	Expected uint32
	Running  uint32
	Stopped  uint32
}

// ProjectContainerCounts evaluates a caller-supplied synthetic aggregate under
// the current purpose and exact consent revision lock. No collection, storage,
// network disclosure or reusable authorization is implemented.
func (g Gate) ProjectContainerCounts(ctx context.Context, credential string, r Request, counts ContainerCounts) (ContainerCounts, error) {
	if counts.Expected > MaxSyntheticCount || counts.Running > counts.Expected ||
		counts.Stopped != counts.Expected-counts.Running {
		return ContainerCounts{}, ErrDenied
	}
	var result ContainerCounts
	err := g.check(ctx, credential, r, "native-session", "", Purpose, Scope, Notice, Recipient, Retention, Data, func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		result = counts
		return nil
	})
	if err != nil {
		return ContainerCounts{}, ErrDenied
	}
	return result, nil
}
