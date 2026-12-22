// Package impact explains a proposed synthetic privacy choice before it is
// recorded. A report is an explanation, never a permission: only the owning
// choice state can record a decision, and only a source can observe an effect.
package impact

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"strconv"
	"time"

	"github.com/GoreeCloud/goreeshield/internal/choices"
)

const (
	Kind         = "goreeshield-synthetic-privacy-impact"
	digestDomain = "goreeshield/privacy-impact/v1\n"
)

// ErrNotEvaluable is deliberately generic: state and decoder errors can carry
// private identifiers that must not reach a caller or a log.
var ErrNotEvaluable = errors.New("proposed choice cannot be evaluated")

// Other describes a purpose that the proposed choice leaves alone.
type Other struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Allowed bool   `json:"allowed"`
}

// Report describes one proposed change. Revisions are decimal strings so that
// JavaScript clients cannot lose precision. It holds no time, subject,
// credential or location, so equal proposals always produce equal reports.
type Report struct {
	SchemaVersion        int     `json:"schema_version"`
	Kind                 string  `json:"kind"`
	Purpose              string  `json:"purpose"`
	Name                 string  `json:"name"`
	Notice               string  `json:"notice"`
	NoticeVersion        string  `json:"notice_version"`
	Data                 string  `json:"data"`
	Recipient            string  `json:"recipient"`
	Retention            string  `json:"retention"`
	Grant                bool    `json:"grant"`
	AllowedBefore        bool    `json:"allowed_before"`
	AllowedAfter         bool    `json:"allowed_after"`
	BaseRevision         string  `json:"base_revision"`
	ResultRevision       string  `json:"result_revision"`
	Unaffected           []Other `json:"unaffected"`
	SyntheticOnly        bool    `json:"synthetic_only"`
	StartsProcessing     bool    `json:"starts_processing"`
	SourceEffectObserved bool    `json:"source_effect_observed"`
	DeletesExistingData  bool    `json:"deletes_existing_data"`
}

// Evaluate applies the proposal to a private copy using the same Grant and
// Withdraw transitions that record a real choice. The explanation therefore
// cannot drift from the recorded behavior, and the caller's state is unchanged.
func Evaluate(current choices.State, purposeID string, grant bool, now time.Time) (Report, error) {
	purpose, ok := choices.FindPurpose(purposeID)
	if !ok || current.Validate() != nil {
		return Report{}, ErrNotEvaluable
	}
	next := current
	next.Choices = maps.Clone(current.Choices)
	var err error
	if grant {
		// The proposal assumes the acknowledgement that recording still demands.
		err = next.Grant(purposeID, purpose.NoticeVersion, true, now)
	} else {
		err = next.Withdraw(purposeID, now)
	}
	if err != nil || next.Allowed(purposeID) != grant {
		return Report{}, ErrNotEvaluable
	}
	report := Report{
		SchemaVersion: 1, Kind: Kind,
		Purpose: purpose.ID, Name: purpose.Name, Notice: purpose.Notice,
		NoticeVersion: purpose.NoticeVersion, Data: purpose.Data,
		Recipient: purpose.Recipient, Retention: purpose.Retention,
		Grant: grant, AllowedBefore: current.Allowed(purposeID), AllowedAfter: grant,
		BaseRevision:   strconv.FormatUint(current.Revision, 10),
		ResultRevision: strconv.FormatUint(next.Revision, 10),
		Unaffected:     []Other{}, SyntheticOnly: true,
	}
	for _, other := range choices.Registry() {
		if other.ID == purposeID {
			continue
		}
		before := current.Allowed(other.ID)
		if next.Allowed(other.ID) != before {
			// One purpose must never change another. Refuse to explain it away.
			return Report{}, ErrNotEvaluable
		}
		report.Unaffected = append(report.Unaffected, Other{other.ID, other.Name, before})
	}
	return report, nil
}

// Digest identifies the exact explanation shown. It detects a change between
// review and recording; it is not a signature and authenticates nobody.
func (r Report) Digest() (string, error) {
	body, err := json.Marshal(r)
	if err != nil {
		return "", ErrNotEvaluable
	}
	sum := sha256.Sum256(append([]byte(digestDomain), body...))
	return hex.EncodeToString(sum[:]), nil
}

// Matches reports whether a reviewed digest still describes this proposal.
func (r Report) Matches(reviewed string) bool {
	digest, err := r.Digest()
	return err == nil && subtle.ConstantTimeCompare([]byte(digest), []byte(reviewed)) == 1
}
