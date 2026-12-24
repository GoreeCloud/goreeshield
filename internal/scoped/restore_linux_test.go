//go:build linux

package scoped

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/GoreeCloud/goreeshield/internal/choices"
)

const (
	metrics = "demo-local-metrics"
	remote  = "demo-remote-assistance"
)

func change(t *testing.T, d Directory, person string, edit func(*choices.State) error) {
	t.Helper()
	store, err := d.StoreInstance("home", "personal", person)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Update(edit); err != nil {
		t.Fatal(err)
	}
}

func grant(purpose string, at time.Time) func(*choices.State) error {
	return func(s *choices.State) error { return s.Grant(purpose, "1", true, at) }
}

func state(t *testing.T, d Directory, person string) choices.State {
	t.Helper()
	store, err := d.StoreInstance("home", "personal", person)
	if err != nil {
		t.Fatal(err)
	}
	s, err := store.Read()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// copied makes the ordinary copy that any backup tool would make.
func copied(t *testing.T, from string) string {
	t.Helper()
	to := filepath.Join(t.TempDir(), "copy")
	if out, err := exec.Command("cp", "-a", from, to).CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
	return to
}

func live(t *testing.T) (Directory, time.Time) {
	t.Helper()
	d := Directory{Root: filepath.Join(t.TempDir(), "choices")}
	if err := d.Claim(); err != nil {
		t.Fatal(err)
	}
	start := time.Now().Add(-time.Hour)
	change(t, d, "alex", grant(metrics, start))
	change(t, d, "alex", grant(remote, start))
	change(t, d, "blair", func(s *choices.State) error { return s.Withdraw(metrics, start) })
	return d, start
}

func TestRestoreNeverTurnsAChoiceBackOn(t *testing.T) {
	d, start := live(t)
	backup := copied(t, d.Root)
	// Alex withdraws after the backup was made.
	change(t, d, "alex", func(s *choices.State) error { return s.Withdraw(metrics, start.Add(time.Minute)) })
	last := state(t, d, "alex").Revision

	back := Directory{Root: filepath.Join(t.TempDir(), "restored")}
	now := time.Now()
	if people, err := back.Restore(backup, now); err != nil || people != 2 {
		t.Fatal(people, err)
	}
	if err := back.Claim(); err != nil {
		t.Fatal("a restored folder must start", err)
	}
	alex, blair := state(t, back, "alex"), state(t, back, "blair")
	for _, s := range []choices.State{alex, blair} {
		if s.Allowed(metrics) || s.Allowed(remote) {
			t.Fatal("restore turned a choice on")
		}
		if s.Revision <= last || s.Revision < uint64(now.UnixMilli()) {
			t.Fatal("restore reused a revision", s.Revision)
		}
	}
	if len(alex.Choices) != 2 || !blair.Choices[metrics].ChangedAt.Equal(start) {
		t.Fatal("restore lost history", alex, blair)
	}
	// Alex never turned anything off as far as the backup shows. Blair did, but
	// may have agreed again since, so the time starts over.
	for _, purpose := range []string{metrics, remote} {
		if at, ok := alex.WithdrawnSince(purpose); ok {
			t.Fatal("restore invented a withdrawal", at)
		}
	}
	if at, ok := blair.WithdrawnSince(metrics); !ok || !at.Equal(now.Truncate(time.Millisecond)) {
		t.Fatal("restore lost a withdrawal", at, ok)
	}
	// Restoring a copy of what was restored changes neither.
	again := Directory{Root: filepath.Join(t.TempDir(), "again")}
	later := now.Add(time.Hour)
	if _, err := again.Restore(copied(t, back.Root), later); err != nil {
		t.Fatal(err)
	}
	if at, ok := state(t, again, "alex").WithdrawnSince(metrics); ok {
		t.Fatal("a second restore invented a withdrawal", at)
	}
	if at, ok := state(t, again, "blair").WithdrawnSince(metrics); !ok || !at.Equal(later.Truncate(time.Millisecond)) {
		t.Fatal("a second restore lost a withdrawal", at, ok)
	}
	// The person can review and allow again.
	change(t, back, "alex", grant(metrics, now.Add(time.Second)))
	if !state(t, back, "alex").Allowed(metrics) {
		t.Fatal("a fresh choice was not recorded")
	}
	// The backup was only read.
	if !state(t, Directory{Root: backup}, "alex").Allowed(metrics) {
		t.Fatal("restore changed the backup")
	}
}

func TestFolderThatWasPutBackIsRefused(t *testing.T) {
	d, _ := live(t)
	for range 3 {
		if err := d.Claim(); err != nil {
			t.Fatal("a normal restart was refused", err)
		}
	}
	backup := copied(t, d.Root)
	if err := (Directory{Root: backup}).Claim(); !errors.Is(err, ErrPutBack) {
		t.Fatal("a copied folder was accepted", err)
	}
	// Same address, contents and permissions, and perhaps a reused file number.
	if err := os.RemoveAll(d.Root); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("cp", "-a", backup, d.Root).CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
	if err := d.Claim(); !errors.Is(err, ErrPutBack) {
		t.Fatal("a folder that was put back was accepted", err)
	}
	if err := os.Remove(filepath.Join(d.Root, placeFile)); err != nil {
		t.Fatal(err)
	}
	if err := d.Claim(); !errors.Is(err, ErrPutBack) {
		t.Fatal("choices without a mark were accepted", err)
	}
	// Moving the live folder keeps the same files, so nothing is out of date.
	moved, _ := live(t)
	target := filepath.Join(filepath.Dir(moved.Root), "elsewhere")
	if err := os.Rename(moved.Root, target); err != nil {
		t.Fatal(err)
	}
	if err := (Directory{Root: target}).Claim(); err != nil {
		t.Fatal("a moved folder was refused", err)
	}
}

func TestRestoreIsAllOrNothing(t *testing.T) {
	d, _ := live(t)
	empty := func() Directory { return Directory{Root: filepath.Join(t.TempDir(), "restored")} }
	refuse := func(name string, to Directory, backup string, want error) {
		t.Helper()
		if _, err := to.Restore(backup, time.Now()); !errors.Is(err, want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	backup := copied(t, d.Root)
	refuse("into the live folder", d, backup, ErrNotEmpty)
	if !state(t, d, "alex").Allowed(metrics) {
		t.Fatal("a refused restore changed live choices")
	}
	refuse("relative backup", empty(), "backup", ErrBadBackup)
	refuse("missing backup", empty(), filepath.Join(backup, "none"), ErrBadBackup)
	refuse("nothing to restore", empty(), t.TempDir(), ErrBadBackup)

	file := filepath.Join(backup, "instance-"+strings.Repeat("0", 64)+".json")
	for name, body := range map[string]string{
		"damaged":        `{"schema_version":1,`,
		"newer format":   `{"schema_version":2,"revision":1,"choices":{}}`,
		"repeated field": `{"schema_version":1,"revision":1,"revision":2,"choices":{}}`,
		"too large":      strings.Repeat(" ", 1024*1024+1),
	} {
		if err := os.WriteFile(file, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		to := empty()
		refuse(name, to, backup, ErrBadBackup)
		if _, err := os.Stat(to.Root); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: a refused restore wrote something", name)
		}
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	good, err := filepath.Glob(filepath.Join(backup, "instance-*.json"))
	if err != nil || len(good) != 2 {
		t.Fatal(good, err)
	}
	for name, target := range map[string]string{"link to choices": good[0], "link to a device": "/dev/zero"} {
		if err := os.Symlink(target, file); err != nil {
			t.Fatal(err)
		}
		refuse(name, empty(), backup, ErrBadBackup)
		if err := os.Remove(file); err != nil {
			t.Fatal(err)
		}
	}
}
