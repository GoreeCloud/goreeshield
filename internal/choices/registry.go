package choices

import "slices"

// Purpose is a synthetic, illustrative processing declaration. Nothing here
// authorizes a real GoreeCloud application to begin processing personal data.
type Purpose struct {
	ID            string
	Name          string
	Notice        string
	Data          string
	Recipient     string
	Retention     string
	NoticeVersion string
}

var declaredPurposes = []Purpose{
	{
		ID:            "synthetic-documentor-metadata-status",
		Name:          "Demonstration document metadata status",
		Notice:        "Allow a fixed synthetic local document metadata check. No personal document or live account data is processed.",
		Data:          "Synthetic aggregate metadata compliance state and observation time only",
		Recipient:     "Local Mesh development status fixture only",
		Retention:     "No raw receipt, document content, paths, digests, or metadata values retained or exported",
		NoticeVersion: "1",
	},
	{
		ID:            "demo-local-metrics",
		Name:          "Demonstration local metrics",
		Notice:        "Allow a synthetic local-only metrics example. This prototype does not collect or transmit metrics.",
		Data:          "Synthetic demonstration counters only",
		Recipient:     "Local demonstration only; no external recipient",
		Retention:     "No metrics generated or retained by this prototype",
		NoticeVersion: "1",
	},
	{
		ID:            "demo-remote-assistance",
		Name:          "Demonstration remote assistance",
		Notice:        "Allow a synthetic remote-assistance setting. No network requests or remote processing are implemented.",
		Data:          "No actual content collected by this prototype",
		Recipient:     "None; remote operation is not implemented",
		Retention:     "No content generated or retained by this prototype",
		NoticeVersion: "1",
	},
	{
		ID:            "demo-app-sync",
		Name:          "Demonstration app settings sync",
		Notice:        "Allow synthetic app settings to be kept on the test server and copied between your approved test devices. Turning this off stops the copying at once. What the test server holds is deleted 30 days later, unless you turn this on again before then.",
		Data:          "Synthetic app settings only",
		Recipient:     "Your approved test devices and the test server; no external recipient",
		Retention:     "Until 30 days after you turn this off, or until you delete it from one of your devices",
		NoticeVersion: "2",
	},
}

func Registry() []Purpose { return slices.Clone(declaredPurposes) }

func FindPurpose(id string) (Purpose, bool) {
	for _, p := range declaredPurposes {
		if p.ID == id {
			return p, true
		}
	}
	return Purpose{}, false
}
