//go:build linux

package scoped

import "context"

// DecisionReceipt describes a synthetic local consent check, never a source
// operation outcome. No credential, caller identifier, arbitrary error text,
// payload, or state location is retained. It is not a signed assertion.
type DecisionReceipt struct {
	SchemaVersion                int    `json:"schema_version"`
	Kind                         string `json:"kind"`
	Decision                     string `json:"decision"`
	Purpose                      string `json:"purpose"`
	NoticeVersion                string `json:"notice_version"`
	MatchedRevision              uint64 `json:"matched_revision,omitempty"`
	ConsentCheckMatched          bool   `json:"consent_check_matched"`
	SyntheticOnly                bool   `json:"synthetic_only"`
	SourceEffectObserved         bool   `json:"source_effect_observed"`
	WithdrawalCompletionVerified bool   `json:"withdrawal_completion_verified"`
	SignerAuthenticated          bool   `json:"signer_authenticated"`
	ProcessingAuthorized         bool   `json:"processing_authorized"`
	ProductionAuthorized         bool   `json:"production_authorized"`
}

// CheckReceipt uses the existing fixed instance gate exactly once. All refusals
// have the same public shape, independent of whether a record exists. A
// positive receipt is a point-in-time observation, never a reusable grant.
func (g *InstanceGate) CheckReceipt(ctx context.Context, credential, tenant, subject string, revision uint64) (DecisionReceipt, error) {
	result := DecisionReceipt{
		SchemaVersion: 1, Kind: "goreeshield-synthetic-privacy-decision",
		Decision: "refused", Purpose: instancePurpose,
		NoticeVersion: instanceNotice, SyntheticOnly: true,
	}
	if err := g.Check(ctx, credential, tenant, subject, revision); err != nil {
		return result, ErrInstanceDenied
	}
	result.Decision = "consent-check-matched"
	result.MatchedRevision = revision
	result.ConsentCheckMatched = true
	return result, nil
}
