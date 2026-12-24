package choices

import (
	"errors"
	"fmt"
	"math"
	"time"
)

// Choice stores only a local user's last explicit decision. It is NOT an
// authentication token, a regulatory consent certificate, or a durable audit log.
type Choice struct {
	Granted       bool      `json:"granted"`
	NoticeVersion string    `json:"notice_version"`
	ChangedAt     time.Time `json:"changed_at"`
	Revision      uint64    `json:"revision,omitempty"`
}

type State struct {
	SchemaVersion int               `json:"schema_version"`
	Revision      uint64            `json:"revision"`
	Choices       map[string]Choice `json:"choices"`
}

// errStaleGrant identifies a rejected local decision ordering conflict.
// This is not an authenticated anti-replay mechanism.
var errStaleGrant = errors.New("grant time does not advance the prior purpose decision")

func EmptyState() State { return State{SchemaVersion: 1, Choices: map[string]Choice{}} }

// Allowed fails closed for missing, unknown, outdated, or corrupt states.
// A valid grant within a partially corrupted state is not an authorization.
func (s State) Allowed(purposeID string) bool {
	// Direct callers may bypass the store's integrity check. Never authorize
	// any synthetic action from a state with an invalid *unrelated* decision.
	// Legacy unversioned grants remain denied even if their state validates.
	if s.Revision == 0 || s.Validate() != nil {
		return false
	}
	purpose, ok := FindPurpose(purposeID)
	if !ok {
		return false
	}
	choice, ok := s.Choices[purposeID]
	return ok && choice.Granted && choice.Revision > 0 && choice.Revision <= s.Revision && choice.NoticeVersion == purpose.NoticeVersion && !choice.ChangedAt.IsZero()
}

// WithdrawnSince returns when the person turned a purpose off. It returns false
// if they never decided, currently allow it, or only a restore turned it off.
//
// A restore continues the count of revisions from its own time in milliseconds,
// far above any earlier count. So a revision above the time of a decision tells
// that a restore made that decision, or came after it. This needs nothing new
// in the file, and an earlier version can still read it.
//
// The person may have agreed again after the backup was made, so an earlier
// withdrawal counts from the restore. That leaves time to agree once more.
func (s State) WithdrawnSince(purposeID string) (time.Time, bool) {
	if s.Revision == 0 || s.Revision > math.MaxInt64 || s.Validate() != nil {
		return time.Time{}, false
	}
	c, ok := s.Choices[purposeID]
	if !ok || c.Granted || c.Revision == 0 {
		return time.Time{}, false
	}
	decided := c.ChangedAt.UnixMilli()
	if int64(c.Revision) > decided {
		return time.Time{}, false
	}
	if int64(s.Revision) > decided {
		return time.UnixMilli(int64(s.Revision)).UTC(), true
	}
	return c.ChangedAt, true
}

// Unsettled reports a decision that is not the person's own withdrawal: allowed
// now, allowed under an earlier notice, or turned off by a restore.
func (s State) Unsettled(purposeID string) bool {
	_, decided := s.Choices[purposeID]
	_, withdrawn := s.WithdrawnSince(purposeID)
	return decided && !withdrawn
}

func (s *State) Grant(purposeID, noticeVersion string, affirmative bool, now time.Time) error {
	// Direct callers must not mutate a corrupted or unsupported state before
	// the persistence layer has an opportunity to reject it.
	if err := s.Validate(); err != nil {
		return err
	}
	purpose, ok := FindPurpose(purposeID)
	if !ok {
		return errors.New("unknown processing purpose")
	}
	if !affirmative {
		return errors.New("grant requires explicit acknowledgement of the current notice")
	}
	if noticeVersion != purpose.NoticeVersion {
		return fmt.Errorf("notice version mismatch for %q", purposeID)
	}
	if now.IsZero() {
		return errors.New("decision time is required")
	}
	// Reject an older/equal timestamp for this same optional purpose.
	// A delayed stale grant must not revive an already withdrawn decision.
	// Source-signed identity, operation IDs and revision fencing remain required
	// to prevent replay with forged timestamps in a real integration.
	if previous, exists := s.Choices[purposeID]; exists && !now.After(previous.ChangedAt) {
		return errStaleGrant
	}
	if s.Revision == ^uint64(0) {
		return errors.New("choice revision exhausted")
	}
	if s.Choices == nil {
		s.Choices = map[string]Choice{}
	}
	s.Revision++
	s.Choices[purposeID] = Choice{Granted: true, NoticeVersion: purpose.NoticeVersion, ChangedAt: now.UTC(), Revision: s.Revision}
	return nil
}

func (s *State) Withdraw(purposeID string, now time.Time) error {
	// Direct callers must not mutate a corrupted or unsupported state before
	// the persistence layer has an opportunity to reject it.
	if err := s.Validate(); err != nil {
		return err
	}
	purpose, ok := FindPurpose(purposeID)
	if !ok {
		return errors.New("unknown processing purpose")
	}
	if now.IsZero() {
		return errors.New("decision time is required")
	}
	// Withdrawal must remain possible during clock rollback, but must not
	// lower the per-purpose ordering watermark. Otherwise a delayed old grant
	// could look newer than the revoked choice and revive optional processing.
	// ChangedAt is only a local logical floor under skew, not an attested
	// physical event timestamp or a substitute for authenticated sequence IDs.
	if previous, exists := s.Choices[purposeID]; exists && now.Before(previous.ChangedAt) {
		now = previous.ChangedAt
	}
	if s.Revision == ^uint64(0) {
		return errors.New("choice revision exhausted")
	}
	if s.Choices == nil {
		s.Choices = map[string]Choice{}
	}
	s.Revision++
	s.Choices[purposeID] = Choice{Granted: false, NoticeVersion: purpose.NoticeVersion, ChangedAt: now.UTC(), Revision: s.Revision}
	return nil
}

func (s State) Validate() error {
	if s.SchemaVersion != 1 {
		return fmt.Errorf("unsupported state schema version %d", s.SchemaVersion)
	}
	for id, c := range s.Choices {
		if _, ok := FindPurpose(id); !ok {
			return fmt.Errorf("unrecognized purpose in state: %q", id)
		}
		if c.NoticeVersion == "" || c.ChangedAt.IsZero() || c.Revision > s.Revision {
			return fmt.Errorf("invalid or future-revision stored decision for %q", id)
		}
	}
	return nil
}
