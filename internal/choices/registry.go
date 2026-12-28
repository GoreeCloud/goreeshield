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
