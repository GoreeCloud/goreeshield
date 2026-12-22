package webui

import "github.com/GoreeCloud/goreeshield/internal/impact"

// These types are the page's data format. Revisions are decimal strings so that
// JavaScript cannot lose precision.

type Purpose struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Notice        string `json:"notice"`
	Data          string `json:"data"`
	Recipient     string `json:"recipient"`
	Retention     string `json:"retention"`
	NoticeVersion string `json:"notice_version"`
	Allowed       bool   `json:"allowed"`
}

// Activity separates a decision from its effect. It is history for the person
// and can never restore an earlier permission.
type Activity struct {
	Sequence     string `json:"sequence"`
	Purpose      string `json:"purpose"`
	Name         string `json:"name"`
	Granted      bool   `json:"granted"`
	Revision     string `json:"revision"`
	RecordedAt   string `json:"recorded_at"`
	SourceEffect string `json:"source_effect"`
}

// EffectNotObserved: a recorded choice is not evidence that any application
// acted on it.
const EffectNotObserved = "not_observed"

type Snapshot struct {
	Revision         string     `json:"revision"`
	Token            string     `json:"token"`
	Purposes         []Purpose  `json:"purposes"`
	Activity         []Activity `json:"activity"` // newest first
	ActivityRecorded string     `json:"activity_recorded"`
}

type Explanation struct {
	Report impact.Report `json:"report"`
	Digest string        `json:"digest"`
}

// Decision is what the page sends for one choice.
type Decision struct {
	Purpose       string  `json:"purpose"`
	NoticeVersion string  `json:"notice_version"`
	Grant         *bool   `json:"grant"`
	Acknowledged  *bool   `json:"acknowledged"`
	Revision      string  `json:"revision"`
	Impact        *string `json:"impact"`
}
