package choices

import (
	"math"
	"testing"
	"time"
)

var fixed = time.Date(2026, 10, 25, 12, 0, 0, 0, time.UTC)

func TestDefaultDenyAndExplicitGrant(t *testing.T) {
	s := EmptyState()
	if s.Allowed("demo-local-metrics") || s.Allowed("unknown") {
		t.Fatal("a missing choice must deny")
	}
	if err := s.Grant("demo-local-metrics", "1", false, fixed); err == nil {
		t.Fatal("grant without acknowledgement")
	}
	if err := s.Grant("demo-local-metrics", "older", true, fixed); err == nil {
		t.Fatal("stale notice accepted")
	}
	if err := s.Grant("unknown", "1", true, fixed); err == nil {
		t.Fatal("unknown purpose accepted")
	}
	if err := s.Grant("demo-local-metrics", "1", true, fixed); err != nil {
		t.Fatal(err)
	}
	if !s.Allowed("demo-local-metrics") {
		t.Fatal("recorded consent should allow only this example")
	}
	if s.Allowed("demo-remote-assistance") {
		t.Fatal("grant leaked into another purpose")
	}
	if err := s.Withdraw("demo-local-metrics", fixed.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if s.Allowed("demo-local-metrics") {
		t.Fatal("withdrawal must deny")
	}
}

func TestStaleNoticeAndInvalidState(t *testing.T) {
	s := EmptyState()
	if err := s.Grant("demo-remote-assistance", "1", true, fixed); err != nil {
		t.Fatal(err)
	}
	s.Choices["demo-remote-assistance"] = Choice{Granted: true, NoticeVersion: "0", ChangedAt: fixed}
	if s.Allowed("demo-remote-assistance") {
		t.Fatal("stale notice must deny")
	}
	s.SchemaVersion = 77
	if err := s.Validate(); err == nil {
		t.Fatal("unknown schema silently accepted")
	}
}

func TestWithdrawnSinceIsOnlyThePersonsOwnDecision(t *testing.T) {
	const id = "demo-app-sync"
	start := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	s := EmptyState()
	// The same steps as scoped.Directory.Restore.
	restore := func(now time.Time) {
		t.Helper()
		s.Revision = max(s.Revision, uint64(now.UnixMilli()))
		for id, choice := range s.Choices {
			if choice.Granted {
				if err := s.Withdraw(id, now); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	check := func(name string, want time.Time, wanted, unsettled bool) {
		t.Helper()
		if at, ok := s.WithdrawnSince(id); ok != wanted || !at.Equal(want) || s.Unsettled(id) != unsettled {
			t.Fatalf("%s: %v %v %v", name, at, ok, s.Unsettled(id))
		}
	}
	check("never asked", time.Time{}, false, false)
	purpose, _ := FindPurpose(id)
	if err := s.Grant(id, purpose.NoticeVersion, true, start); err != nil {
		t.Fatal(err)
	}
	check("allowed", time.Time{}, false, true)
	old := s.Choices[id]
	old.NoticeVersion = "0"
	s.Choices[id] = old
	check("allowed under an earlier notice", time.Time{}, false, true)
	off := start.Add(time.Hour)
	if err := s.Withdraw(id, off); err != nil {
		t.Fatal(err)
	}
	check("withdrawn", off, true, false)
	// Restores move the date, but never make one up.
	for days := range 2 {
		back := off.Add(time.Duration(1+days) * 24 * time.Hour)
		restore(back)
		check("withdrawn before a restore", back, true, false)
	}
	if err := s.Grant(id, purpose.NoticeVersion, true, off.Add(72*time.Hour)); err != nil {
		t.Fatal(err)
	}
	check("allowed again", time.Time{}, false, true)
	for hours := range 3 {
		if restore(off.Add(time.Duration(100+hours) * time.Hour)); s.Allowed(id) {
			t.Fatal("a restore allowed something")
		}
		check("turned off by a restore", time.Time{}, false, true)
	}
	own := off.Add(200 * time.Hour)
	if err := s.Withdraw(id, own); err != nil {
		t.Fatal(err)
	}
	check("withdrawn after a restore", own, true, false)

	// A later decision about something else moves nothing.
	if err := s.Grant("demo-local-metrics", "1", true, own.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	check("another decision later", own, true, false)
	for name, revision := range map[string]uint64{"unversioned": 0, "impossible": math.MaxUint64} {
		wrong := State{SchemaVersion: 1, Revision: max(revision, 1), Choices: map[string]Choice{id: s.Choices[id]}}
		c := wrong.Choices[id]
		c.Revision = revision
		wrong.Choices[id] = c
		if at, ok := wrong.WithdrawnSince(id); ok {
			t.Error(name, at)
		}
	}
	s.Choices["unknown"] = s.Choices[id]
	check("damaged", time.Time{}, false, true)
}
