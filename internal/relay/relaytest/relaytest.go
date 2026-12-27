// Package relaytest is a disposable stand-in for GoreeCloud Relay's consent API,
// for tests and the local demo only. People and connections are made up.
package relaytest

import (
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/GoreeCloud/goreeshield/internal/relay"
)

// TB is the part of testing.TB used here, so the demo does not link testing.
type TB interface{ Cleanup(func()) }

type row struct {
	relay.Connection
	person string
}

type entry struct {
	relay.Event
	person string
}

// Relay answers only for tokens that check accepts, with the person they name.
type Relay struct {
	*httptest.Server
	check func(token, scope string) (person string, ok bool)

	mu     sync.Mutex
	rows   []*row
	events []entry
	down   bool
	calls  int
}

func New(t TB, check func(token, scope string) (string, bool)) *Relay {
	r := &Relay{check: check}
	r.Server = httptest.NewTLSServer(http.HandlerFunc(r.serve))
	t.Cleanup(r.Close)
	return r
}

func (r *Relay) Roots() *x509.CertPool {
	roots := x509.NewCertPool()
	roots.AddCert(r.Certificate())
	return roots
}

func (r *Relay) set(f func()) { r.mu.Lock(); defer r.mu.Unlock(); f() }

func (r *Relay) SetDown(down bool) { r.set(func() { r.down = down }) }

// Calls is the number of requests received.
func (r *Relay) Calls() (n int) { r.set(func() { n = r.calls }); return n }

// Add makes a new connection for a person, switched on by the server and not yet
// allowed, and returns its number.
func (r *Relay) Add(person, source, host string, n relay.Notice, at time.Time) (id int64) {
	r.set(func() {
		id = int64(len(r.rows) + 1)
		c := &row{relay.Connection{ID: id, Source: source, Subscriber: "sub-" + strconv.FormatInt(id, 10), Destination: host, Enabled: true, Revision: 1, Notice: n, KeptHours: 48}, person}
		r.rows = append(r.rows, c)
		r.record(c, "requested", at)
	})
	return id
}

// Happen applies one event, as the person or the server's operator would.
func (r *Relay) Happen(id int64, event string, at time.Time) {
	r.set(func() {
		c := r.rows[id-1]
		switch event {
		case "allowed", "turned_on":
			c.Consent = true
		case "withdrawn", "turned_off", "changed":
			c.Consent = false
		case "paused":
			c.Enabled = false
		case "resumed":
			c.Enabled = true
		}
		c.Revision++
		r.record(c, event, at)
	})
}

// Consented tells a test what Relay has on record.
func (r *Relay) Consented(id int64) (yes bool) {
	r.set(func() { yes = r.rows[id-1].Consent })
	return yes
}

func (r *Relay) record(c *row, event string, at time.Time) {
	if event != "paused" && event != "resumed" {
		c.LastEvent, c.LastAt = event, at
	}
	r.events = append(r.events, entry{relay.Event{ID: int64(len(r.events) + 1), At: at, Connection: c.ID, Event: event, Source: c.Source, Subscriber: c.Subscriber, Notice: c.Notice}, c.person})
}

func (r *Relay) serve(w http.ResponseWriter, q *http.Request) {
	answer := func(code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}
	status := func(code int, text string) { answer(code, map[string]string{"status": text}) }
	token, _ := strings.CutPrefix(q.Header.Get("Authorization"), "Bearer ")
	scope := relay.WriteScope
	if q.Method == http.MethodGet {
		scope = relay.ReadScope
	}
	person, ok := r.check(token, scope)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls++
	if r.down {
		status(503, "unavailable")
		return
	}
	if !ok {
		status(401, "unauthorized")
		return
	}
	id, single := strings.CutPrefix(q.URL.Path, "/v1/consents/")
	switch {
	case q.Method == "GET" && q.URL.Path == "/v1/consents":
		items := []relay.Connection{}
		for _, c := range r.rows {
			if c.person == person {
				items = append(items, c.Connection)
			}
		}
		answer(200, map[string]any{"items": items, "next": nil})
	case q.Method == "GET" && q.URL.Path == "/v1/consent-history":
		items := []relay.Event{}
		for _, e := range slices.Backward(r.events) {
			if e.person == person {
				items = append(items, e.Event)
			}
		}
		slices.SortStableFunc(items, func(a, b relay.Event) int { return b.At.Compare(a.At) })
		answer(200, map[string]any{"items": items, "next": nil})
	case q.Method == "DELETE" && q.URL.Path == "/v1/consents":
		n := 0
		for _, c := range r.rows {
			if c.person == person && c.Consent {
				c.Consent = false
				c.Revision++
				r.record(c, "withdrawn", time.Now())
				n++
			}
		}
		answer(200, map[string]int{"withdrawn": n})
	case q.Method == "PUT" && single:
		var in struct {
			Consent  *bool `json:"consent"`
			Revision int64 `json:"revision"`
		}
		d := json.NewDecoder(q.Body)
		d.DisallowUnknownFields()
		if d.Decode(&in) != nil || in.Consent == nil {
			status(400, "invalid")
			return
		}
		at := slices.IndexFunc(r.rows, func(c *row) bool { return strconv.FormatInt(c.ID, 10) == id && c.person == person })
		if at < 0 {
			status(404, "not_found")
			return
		}
		c := r.rows[at]
		if *in.Consent && c.Revision != in.Revision {
			status(409, "changed")
			return
		}
		if *in.Consent && c.Notice.App == "" {
			status(409, "not_described")
			return
		}
		changed := c.Consent != *in.Consent
		if changed {
			c.Consent = *in.Consent
			c.Revision++
			r.record(c, map[bool]string{true: "allowed", false: "withdrawn"}[c.Consent], time.Now())
		}
		answer(200, map[string]any{"consent": c.Consent, "revision": c.Revision, "changed": changed})
	default:
		http.NotFound(w, q)
	}
}

// Sample fills in the connections of the approved drawing for one person.
func (r *Relay) Sample(person string) {
	now := time.Now()
	day := func(days int, hour int) time.Time {
		return time.Date(now.Year(), now.Month(), now.Day()-days, hour, 15, 0, 0, time.Local)
	}
	r.Add(person, "urn:goreecloud:photos", "frame.home.example", relay.Notice{App: "Photos", Place: "Living room frame", PlaceKind: "frame", What: "New photos in the Family album, with their date",
		When: "Each time a photo is added", Kept: "The frame decides how long it keeps a photo."}, now.Add(-2*time.Minute))
	clock := r.Add(person, "urn:goreecloud:clock", "light.home.example", relay.Notice{App: "Clock", Place: "Bedroom light", PlaceKind: "light", What: "That your alarm rings, and its time",
		When: "Each time an alarm rings", Kept: "The light keeps nothing."}, day(3, 9))
	r.Happen(clock, "allowed", day(2, 9))
	memos := r.Add(person, "urn:goreecloud:memos", "display.home.example", relay.Notice{App: "Memos", Place: "Kitchen display", PlaceKind: "display", What: "The title of a memo you pin, never its text",
		When: "When you pin or unpin a memo", Kept: "The display shows a title until you unpin it."}, day(9, 18))
	r.Happen(memos, "allowed", day(8, 20))
	r.Happen(memos, "paused", day(6, 9))
	contacts := r.Add(person, "urn:goreecloud:contacts", "chime.home.example", relay.Notice{App: "Contacts", Place: "Door chime", PlaceKind: "chime", What: "A name and the day of the birthday",
		When: "One day before a birthday", Kept: "The chime keeps nothing."}, day(27, 16))
	r.Happen(contacts, "allowed", day(26, 16))
	r.Happen(contacts, "withdrawn", day(14, 10))
}
