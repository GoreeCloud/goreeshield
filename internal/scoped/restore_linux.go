//go:build linux

package scoped

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/GoreeCloud/goreeshield/internal/choices"
)

// Fixed errors. None carries a path or stored value.
var (
	ErrPutBack   = errors.New("the choices folder was copied or put back; use --restore with a new, empty folder")
	ErrNotEmpty  = errors.New("restore needs a new, empty choices folder")
	ErrBadBackup = errors.New("the backup has an unreadable choices file; nothing was restored")
	ErrStorage   = errors.New("the choices folder cannot be used")
)

const placeFile = ".goreeshield-place"

var instanceFile = regexp.MustCompile(`^instance-[0-9a-f]{64}\.json$`)

// place identifies one file on disk by its number and creation time. Copying
// a file, or restoring it from an archive, always makes a different one.
func place(f *os.File) (string, error) {
	var s unix.Statx_t
	if err := unix.Statx(int(f.Fd()), "", unix.AT_EMPTY_PATH, unix.STATX_INO|unix.STATX_BTIME, &s); err != nil || s.Mask&unix.STATX_BTIME == 0 {
		return "", ErrStorage
	}
	return fmt.Sprintf("v1 %d %d.%09d\n", s.Ino, s.Btime.Sec, s.Btime.Nsec), nil
}

// Claim marks a new folder as the live one, or checks that this still is that
// folder. An old copy could hold a permission that was withdrawn later, so a
// copy must go through Restore instead.
//
// It cannot notice files copied into the live folder one by one, or a whole
// disk that was rolled back.
func (d Directory) Claim() error {
	if d.checkRoot() != nil {
		return ErrStorage
	}
	path := filepath.Join(d.Root, placeFile)
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		entries, err := os.ReadDir(d.Root)
		if err != nil {
			return ErrStorage
		}
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), ".json") {
				return ErrPutBack
			}
		}
		return d.mark(path)
	}
	if err != nil {
		return ErrStorage
	}
	defer f.Close()
	here, err := place(f)
	if err != nil {
		return err
	}
	written, err := io.ReadAll(io.LimitReader(f, 256))
	if err != nil {
		return ErrStorage
	}
	if string(written) != here {
		return ErrPutBack
	}
	return nil
}

func (d Directory) mark(path string) error {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return ErrStorage
	}
	temporary := filepath.Join(d.Root, ".place-"+hex.EncodeToString(nonce[:])+".tmp")
	f, err := os.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return ErrStorage
	}
	defer os.Remove(temporary)
	defer f.Close()
	here, err := place(f)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(here); err != nil || f.Sync() != nil {
		return ErrStorage
	}
	// Link fails if another process marked the folder first.
	if os.Link(temporary, path) != nil {
		return ErrStorage
	}
	folder, err := os.Open(d.Root)
	if err != nil {
		return ErrStorage
	}
	defer folder.Close()
	if folder.Sync() != nil {
		return ErrStorage
	}
	return nil
}

// Restore copies people's choices from a backup folder into d, which must be
// empty, and returns how many people it restored. Every permission is turned
// off, because the backup cannot show which ones were withdrawn after it was
// made. The backup is only read.
//
// Revisions continue from the current time in milliseconds, far above any
// earlier count, so an old revision never names a new decision.
func (d Directory) Restore(backup string, now time.Time) (int, error) {
	if !filepath.IsAbs(backup) || now.UnixMilli() <= 0 {
		return 0, ErrBadBackup
	}
	entries, err := os.ReadDir(backup)
	if err != nil {
		return 0, ErrBadBackup
	}
	// Read everything before writing anything.
	restored := map[string]choices.State{}
	for _, e := range entries {
		if !instanceFile.MatchString(e.Name()) {
			continue
		}
		state, err := readBackup(filepath.Join(backup, e.Name()))
		if err != nil {
			return 0, ErrBadBackup
		}
		state.Revision = max(state.Revision, uint64(now.UnixMilli()))
		for id, choice := range state.Choices {
			if choice.Granted && state.Withdraw(id, now) != nil {
				return 0, ErrBadBackup
			}
		}
		restored[e.Name()] = state
	}
	if len(restored) == 0 {
		return 0, ErrBadBackup
	}
	if d.checkRoot() != nil {
		return 0, ErrStorage
	}
	if existing, err := os.ReadDir(d.Root); err != nil {
		return 0, ErrStorage
	} else if len(existing) != 0 {
		return 0, ErrNotEmpty
	}
	for name, state := range restored {
		store := choices.Store{Path: filepath.Join(d.Root, name)}
		if store.Update(func(s *choices.State) error { *s = state; return nil }) != nil {
			return 0, ErrStorage
		}
	}
	// Marked last: after an interruption the folder is refused, not half used.
	if err := d.mark(filepath.Join(d.Root, placeFile)); err != nil {
		return 0, err
	}
	return len(restored), nil
}

func readBackup(path string) (choices.State, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return choices.State{}, err
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		return choices.State{}, ErrBadBackup
	}
	return choices.Decode(f)
}
