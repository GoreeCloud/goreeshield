//go:build linux

// Package testfixture provides synthetic Linux test resources only.
package testfixture

import (
	"os"
	"testing"
)

// ShortSocketDir creates an owner-private short pathname independent of TMPDIR.
// Linux Unix-domain pathname sockets have a fixed byte limit.
func ShortSocketDir(t testing.TB) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "gs-sock-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Error(err)
		}
	})
	return dir
}
