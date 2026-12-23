package impact

import (
	"errors"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/GoreeCloud/goreeshield/internal/choices"
)

const (
	metrics = "demo-local-metrics"
	remote  = "demo-remote-assistance"
)

var start = time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)

func evaluate(t *testing.T, s choices.State, id string, grant bool, at time.Time) Report {
	t.Helper()
	r, err := Evaluate(s, id, grant, at)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func digest(t *testing.T, r Report) string {
	t.Helper()
	d, err := r.Digest()
	if err != nil || len(d) != 64 {
		t.Fatal("digest", d, err)
	}
	return d
}

func TestReportPredictsRecordedStateWithoutMutation(t *testing.T) {
	state := choices.EmptyState()
	at := start
	for _, grant := range []bool{true, false, true} {
		at = at.Add(time.Second)
		original := state
		original.Choices = maps.Clone(state.Choices)
		r := evaluate(t, state, metrics, grant, at)
		if !reflect.DeepEqual(state, original) {
			t.Fatal("evaluation mutated the caller's state")
		}
		var err error
		if grant {
			err = state.Grant(metrics, r.NoticeVersion, true, at)
		} else {
			err = state.Withdraw(metrics, at)
		}
		if err != nil {
			t.Fatal(err)
		}
		if state.Allowed(metrics) != r.AllowedAfter || state.Allowed(remote) != r.Unaffected[0].Allowed {
			t.Fatal("report disagrees with the recorded result")
		}
	}
	if state.Revision != 3 {
		t.Fatal("unexpected revision", state.Revision)
	}
}

func TestReportNeverClaimsAnEffect(t *testing.T) {
	r := evaluate(t, choices.EmptyState(), metrics, true, start)
	if !r.SyntheticOnly || r.StartsProcessing || r.SourceEffectObserved || r.DeletesExistingData {
		t.Fatal("report overstates its scope")
	}
	if r.AllowedBefore || !r.AllowedAfter || r.BaseRevision != "0" || r.ResultRevision != "1" {
		t.Fatal("unexpected transition", r)
	}
	if len(r.Unaffected) != len(choices.Registry())-1 || r.Unaffected[0].ID != remote || slices.ContainsFunc(r.Unaffected, func(p Other) bool { return p.ID == metrics || p.Allowed }) {
		t.Fatal("unaffected purposes not disclosed", r.Unaffected)
	}
}

func TestDigestBindsExactProposal(t *testing.T) {
	state := choices.EmptyState()
	base := evaluate(t, state, metrics, true, start)
	want := digest(t, base)
	if !base.Matches(want) || digest(t, evaluate(t, state, metrics, true, start.Add(time.Hour))) != want {
		t.Fatal("equal proposals must have equal digests")
	}
	for _, bad := range []string{"", want[:63], want + "0", strings.Repeat("0", 64)} {
		if base.Matches(bad) {
			t.Fatalf("accepted %q", bad)
		}
	}
	changedNotice := base
	changedNotice.Notice += " Edited without a version change."
	if changedNotice.Matches(want) {
		t.Fatal("changed notice text matched the reviewed explanation")
	}
	if evaluate(t, state, remote, true, start).Matches(want) || evaluate(t, state, metrics, false, start).Matches(want) {
		t.Fatal("a different proposal matched")
	}
	if err := state.Grant(remote, "1", true, start); err != nil {
		t.Fatal(err)
	}
	if evaluate(t, state, metrics, true, start).Matches(want) {
		t.Fatal("a changed base state matched")
	}
}

func TestEvaluateFailsClosedWithoutDisclosure(t *testing.T) {
	const private = "private-purpose-name"
	withdrawn := choices.EmptyState()
	if err := withdrawn.Withdraw(metrics, start); err != nil {
		t.Fatal(err)
	}
	exhausted := choices.EmptyState()
	exhausted.Revision = ^uint64(0)
	corrupt := choices.State{SchemaVersion: 1, Revision: 1, Choices: map[string]choices.Choice{
		private: {Granted: true, NoticeVersion: "1", ChangedAt: start, Revision: 1}}}
	for name, tc := range map[string]struct {
		state choices.State
		id    string
		at    time.Time
	}{
		"unknown purpose":    {choices.EmptyState(), private, start},
		"unsupported schema": {choices.State{SchemaVersion: 2}, metrics, start},
		"zero state":         {choices.State{}, metrics, start},
		"corrupt unrelated":  {corrupt, metrics, start},
		"missing time":       {choices.EmptyState(), metrics, time.Time{}},
		"clock rollback":     {withdrawn, metrics, start.Add(-time.Minute)},
		"revision exhausted": {exhausted, metrics, start},
	} {
		r, err := Evaluate(tc.state, tc.id, true, tc.at)
		if !errors.Is(err, ErrNotEvaluable) || r.Kind != "" || strings.Contains(err.Error(), private) {
			t.Errorf("%s: %v %v", name, r, err)
		}
	}
}

func TestNilChoicesMapIsEvaluable(t *testing.T) {
	r := evaluate(t, choices.State{SchemaVersion: 1}, metrics, true, start)
	if !r.AllowedAfter {
		t.Fatal("grant from a valid empty state was not explained")
	}
}
