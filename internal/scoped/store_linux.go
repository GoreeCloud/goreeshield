//go:build linux

// Package scoped maps synthetic tenant/subject pairs to separate local choice
// files. It is NOT a production multitenant storage or OS isolation system.
package scoped

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"path/filepath"
	"strings"

	"github.com/GoreeCloud/goreeshield/internal/choices"
)

var ErrInvalidScope = errors.New("invalid synthetic tenant or subject")

// Directory is a private Linux directory containing one choice store per
// synthetic tenant/subject pair. All records still share one Unix account.
type Directory struct {
	Root string
}

func validateID(id string) bool {
	if len(id) < 3 || len(id) > 64 {
		return false
	}
	for _, r := range id {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			continue
		}
		return false
	}
	return true
}

func (d Directory) checkRoot() error {
	// Reuse the no-follow directory descriptor walk instead of checking
	// ancestry and subsequently resolving it again through MkdirAll.
	return choices.EnsurePrivateDirectory(d.Root)
}

// Store derives a stable local path without including raw subject/tenant in
// filenames. The deterministic digest is NOT encryption or anonymization.
func (d Directory) Store(tenant, subject string) (choices.Store, error) {
	if !validateID(tenant) || !validateID(subject) || strings.ContainsAny(tenant+subject, "/\\") {
		return choices.Store{}, ErrInvalidScope
	}
	if err := d.checkRoot(); err != nil {
		return choices.Store{}, err
	}
	digest := sha256.Sum256([]byte("goreeshield-synthetic-scope-v1\x00" + tenant + "\x00" + subject))
	name := "scope-" + hex.EncodeToString(digest[:]) + ".json"
	return choices.Store{Path: filepath.Join(d.Root, name)}, nil
}

// StoreInstance deliberately has a different domain and filename prefix from
// legacy tenant/subject stores. Never import or reinterpret legacy consent.
func (d Directory) StoreInstance(instance, tenant, subject string) (choices.Store, error) {
	if !validateID(instance) || !validateID(tenant) || !validateID(subject) {
		return choices.Store{}, ErrInvalidScope
	}
	if err := d.checkRoot(); err != nil {
		return choices.Store{}, err
	}
	digest := sha256.Sum256([]byte("goreeshield-synthetic-instance-v1\x00" + instance + "\x00" + tenant + "\x00" + subject))
	name := "instance-" + hex.EncodeToString(digest[:]) + ".json"
	return choices.Store{Path: filepath.Join(d.Root, name)}, nil
}
