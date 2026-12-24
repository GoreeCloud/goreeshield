package choices

import (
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
	for range 2 {
		back := off.Add(48 * time.Hour)
		if err := s.Restore(back); err != nil {
			t.Fatal(err)
		}
		check("withdrawn before a restore", back, true, false)
	}
	if err := s.Grant(id, purpose.NoticeVersion, true, off.Add(72*time.Hour)); err != nil {
		t.Fatal(err)
	}
	check("allowed again", time.Time{}, false, true)
	for hours := range 3 {
		if err := s.Restore(off.Add(time.Duration(100+hours) * time.Hour)); err != nil || s.Allowed(id) {
			t.Fatal(err)
		}
		check("turned off by a restore", time.Time{}, false, true)
	}
	own := off.Add(200 * time.Hour)
	if err := s.Withdraw(id, own); err != nil {
		t.Fatal(err)
	}
	check("withdrawn after a restore", own, true, false)

	damaged := s.Choices[id]
	damaged.Granted, damaged.RestoredAt = true, own
	s.Choices[id] = damaged
	if s.Validate() == nil || s.Allowed(id) {
		t.Fatal("a restored permission was accepted")
	}
	check("damaged", time.Time{}, false, true)
}
