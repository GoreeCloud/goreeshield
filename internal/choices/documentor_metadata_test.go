package choices

import (
	"testing"
	"time"
)

func TestDocumentorMetadataPurposeIsolation(t *testing.T) {
	const purpose = "synthetic-documentor-metadata-status"
	p, ok := FindPurpose(purpose)
	if !ok || p.NoticeVersion != "1" || p.Data == "" || p.Recipient == "" || p.Retention == "" {
		t.Fatal("missing purpose-specific notice")
	}
	s := EmptyState()
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	if s.Allowed(purpose) {
		t.Fatal("default choice must deny")
	}
	if err := s.Grant("demo-local-metrics", "1", true, now); err != nil {
		t.Fatal(err)
	}
	if s.Allowed(purpose) {
		t.Fatal("unrelated permission must not grant Documentor purpose")
	}
	for _, v := range []struct {
		notice string
		ack    bool
	}{{"0", true}, {"1", false}} {
		if err := s.Grant(purpose, v.notice, v.ack, now); err == nil {
			t.Fatal("invalid acknowledgement accepted")
		}
	}
	if err := s.Grant(purpose, "1", true, now); err != nil || !s.Allowed(purpose) {
		t.Fatal("explicit current notice grant must admit")
	}
	if s.Allowed("demo-remote-assistance") {
		t.Fatal("Documentor grant must not grant unrelated processing")
	}
	if err := s.Withdraw(purpose, now.Add(time.Second)); err != nil || s.Allowed(purpose) {
		t.Fatal("withdrawal must deny")
	}
	if err := s.Grant(purpose, "1", true, now); err == nil || s.Allowed(purpose) {
		t.Fatal("stale grant must not revive withdrawn choice")
	}
	if !s.Allowed("demo-local-metrics") {
		t.Fatal("withdrawal must not change unrelated choice")
	}
	if err := s.Grant(purpose, "1", true, now.Add(2*time.Second)); err != nil || !s.Allowed(purpose) {
		t.Fatal("new explicit acknowledgement must admit")
	}
	s.SchemaVersion = 99
	if s.Allowed(purpose) {
		t.Fatal("corrupt state must deny")
	}
}
