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
		ID:            "synthetic-catalog-status-qualification",
		Name:          "Demonstration command catalog status",
		Notice:        "Allow a synthetic local-only status check of a fictional command catalog. This prototype never reads the real catalog or discloses command text.",
		Data:          "Fictional status only; no actual command text or personal information",
		Recipient:     "Local development Mesh fixture only",
		Retention:     "No raw response retained or exported",
		NoticeVersion: "1",
	},
	{
		ID:            "demo-containers-native-observation",
		Name:          "Demonstration native container session observation",
		Notice:        "Allow a synthetic local-only check of optional aggregate session counts. This prototype does not connect to a Containers host or collect workload data.",
		Data:          "Synthetic expected, running and stopped counts only",
		Recipient:     "Local development management fixture only",
		Retention:     "No observation data retained or exported",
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
