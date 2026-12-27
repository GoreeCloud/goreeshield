//go:build linux

package web

import (
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/GoreeCloud/goreeshield/internal/identity"
	"github.com/GoreeCloud/goreeshield/internal/identity/issuertest"
	"github.com/GoreeCloud/goreeshield/internal/relay"
	"github.com/GoreeCloud/goreeshield/internal/relay/relaytest"
)

// withRelay adds a made-up Relay and notes every token that it receives.
func withRelay(t *testing.T) (*fixture, *relaytest.Relay, func() []string) {
	t.Helper()
	f := setup(t)
	var mu sync.Mutex
	seen := map[string]bool{}
	r := relaytest.New(t, func(token, scope string) (string, bool) {
		mu.Lock()
		seen[token] = true
		mu.Unlock()
		return f.issuer.Person(token, relay.Audience, scope)
	})
	r.Sample(issuertest.People["alex"])
	c := f.config()
	c.RelayURL, c.RelayCAs = r.URL, r.Roots()
	s, err := New(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	s.store.now = func() time.Time { return time.Now().Add(f.clock) }
	f.server = s
	return f, r, func() (out []string) {
		mu.Lock()
		defer mu.Unlock()
		for token := range seen {
			out = append(out, token)
		}
		return out
	}
}

func (b *browser) connections(method, path, body string) connectionsPage {
	b.f.t.Helper()
	var p connectionsPage
	if err := json.Unmarshal([]byte(b.api(200, method, path, body)), &p); err != nil {
		b.f.t.Fatal(err)
	}
	return p
}

func choose(c connection, allow bool) string {
	return `{"id":"` + c.ID + `","revision":"` + c.Revision + `","allow":` + strconv.FormatBool(allow) + `,"acknowledged":` + strconv.FormatBool(allow) + `}`
}

func TestPeopleDecideAboutTheirOwnConnections(t *testing.T) {
	f, r, _ := withRelay(t)
	alex, blair := f.signedIn("alex"), f.signedIn("blair")
	if !alex.session().Connections {
		t.Fatal("the page is not told about connections")
	}
	p := alex.connections("GET", "connections", "")
	if len(p.Connections) != 4 || len(p.Activity) != 9 || p.ActivityMore {
		t.Fatal(p)
	}
	photos, memos := p.Connections[0], p.Connections[2]
	if photos.App != "Photos" || photos.Place != "Living room frame" || photos.Allowed || photos.Paused || !photos.Described || photos.LastEvent != "requested" || photos.KeptHours != 48 || photos.Destination != "frame.home.example" {
		t.Fatal(photos)
	}
	if !memos.Allowed || !memos.Paused || memos.LastEvent != "allowed" {
		t.Fatal(memos)
	}
	if p := blair.connections("GET", "connections", ""); len(p.Connections) != 0 || len(p.Activity) != 0 {
		t.Fatal("blair sees somebody else's", p)
	}

	// Allowing needs the acknowledgement and the revision that was shown.
	for _, bad := range []string{`{}`, `{"id":"1","revision":"1"}`, `{"id":"1","revision":"1","allow":true}`, `{"id":"1","revision":"1","allow":true,"acknowledged":false}`,
		`{"id":1,"revision":"1","allow":false}`, `{"id":"-1","revision":"1","allow":false}`, `{"id":"1","revision":"","allow":false}`, `{"id":"1","revision":"1","allow":false,"person":"x"}`} {
		alex.api(400, "POST", "connections", bad)
	}
	blair.api(409, "POST", "connections", choose(photos, true))
	if r.Consented(1) {
		t.Fatal("recorded a refused decision")
	}
	p = alex.connections("POST", "connections", choose(photos, true))
	if !p.Connections[0].Allowed || !r.Consented(1) || p.Activity[0].Event != "allowed" || p.Activity[0].App != "Photos" {
		t.Fatal(p)
	}

	// Changed while the person looked: nothing is allowed, and withdrawing still works.
	old := p.Connections[0]
	r.Happen(1, "changed", time.Now())
	alex.api(409, "POST", "connections", choose(old, true))
	if r.Consented(1) {
		t.Fatal("allowed something that was not shown")
	}
	p = alex.connections("GET", "connections", "")
	if p.Connections[0].LastEvent != "changed" || p.Connections[0].Allowed {
		t.Fatal(p.Connections[0])
	}
	r.Happen(2, "paused", time.Now())
	clock := p.Connections[1]
	if p = alex.connections("POST", "connections", choose(clock, false)); p.Connections[1].Allowed || r.Consented(2) {
		t.Fatal("withdrawing needs no current revision", p.Connections[1])
	}
	if p = alex.connections("POST", "connections/withdraw-all", `{}`); p.Connections[2].Allowed || r.Consented(3) {
		t.Fatal(p)
	}
}

func TestAConnectionWithoutADescriptionCannotBeAllowed(t *testing.T) {
	f, r, _ := withRelay(t)
	id := r.Add(issuertest.People["blair"], "urn:example:door", "x.example", relay.Notice{}, time.Now())
	blair := f.signedIn("blair")
	c := blair.connections("GET", "connections", "").Connections[0]
	if c.Described || c.App != "urn:example:door" || c.Place != "sub-5" {
		t.Fatal(c)
	}
	blair.api(409, "POST", "connections", choose(c, true))
	if r.Consented(id) {
		t.Fatal("allowed without a description")
	}
}

func TestEachServiceGetsItsOwnToken(t *testing.T) {
	f, _, tokens := withRelay(t)
	b := f.signedIn("alex")
	b.allow(metrics)
	b.connections("GET", "connections", "")
	b.connections("GET", "connections", "")
	b.allowed(metrics)
	if got := tokens(); len(got) != 1 {
		t.Fatal("tokens sent to Relay", len(got))
	} else if _, ok := f.issuer.Person(got[0], identity.Audience, identity.ReadScope); ok {
		t.Fatal("Relay received a token that GoreeShield accepts")
	}
	if n := f.issuer.RefreshCount(); n != 1 {
		t.Fatal("refresh tokens in use", n)
	}
	// Short tokens are renewed for each service, over and over, with one refresh token.
	f.issuer.SetLifetime(10)
	c := f.signedIn("alex")
	for range 3 {
		c.connections("GET", "connections", "")
		c.allowed(metrics)
	}
	if n := f.issuer.RefreshCount(); n != 2 {
		t.Fatal("refresh tokens in use", n)
	}
	b.api(200, "POST", "sign-out", `{}`)
	if n := f.issuer.RefreshCount(); n != 1 {
		t.Fatal("sign-out left a refresh token", n)
	}
	for _, private := range []string{"eyJ", "refresh-", issuertest.People["alex"], "client_assertion", "home.example:", "sub-"} {
		if strings.Contains(b.seen.String(), private) {
			t.Fatalf("the page received %q", private)
		}
	}
}

func TestChoicesWorkWithoutRelay(t *testing.T) {
	f, r, _ := withRelay(t)
	b := f.signedIn("alex")
	r.SetDown(true)
	b.api(503, "GET", "connections", "")
	b.api(503, "POST", "connections/withdraw-all", `{}`)
	b.allow(metrics)
	b.allowed(metrics)
	r.SetDown(false)
	if p := b.connections("GET", "connections", ""); !p.Connections[1].Allowed {
		t.Fatal("a failed request changed something")
	}
	r.Close()
	b.api(503, "GET", "connections", "")
	b.allowed(metrics)

	// Identity decides who is signed in, for connections too.
	f.issuer.Disable("alex")
	f.issuer.SetLifetime(10)
	b.api(401, "GET", "choices", "")
	if b.session().Mode != "signed-out" {
		t.Fatal("still signed in")
	}
}

func TestOnlyIdentityEndsASession(t *testing.T) {
	f, _, _ := withRelay(t)
	b := f.signedIn("alex")
	b.connections("GET", "connections", "")
	f.issuer.Disable("alex")
	b.api(401, "POST", "connections/withdraw-all", `{}`)
	if b.session().Mode != "signed-out" {
		t.Fatal("still signed in")
	}

	// A Relay that accepts nobody does not sign anyone out.
	f = setup(t)
	asked := 0
	r := relaytest.New(t, func(string, string) (string, bool) { asked++; return "", false })
	c := f.config()
	c.RelayURL, c.RelayCAs = r.URL, r.Roots()
	s, err := New(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	s.store.now = func() time.Time { return time.Now().Add(f.clock) }
	f.server = s
	b = f.signedIn("blair")
	b.api(503, "GET", "connections", "")
	b.allowed()
	if asked != 2 {
		t.Fatal("asked Relay", asked, "times")
	}
}

func TestConnectionsAreOffUnlessConfigured(t *testing.T) {
	f := setup(t)
	b := f.signedIn("alex")
	if b.session().Connections {
		t.Fatal("offered without Relay")
	}
	b.api(404, "GET", "connections", "")
	b.api(404, "POST", "connections/withdraw-all", `{}`)
	for _, address := range []string{"http://relay.example", "https://relay.example/", "https://relay.example/v1", "https://user@relay.example", "https://Relay.example", "relay.example"} {
		c := f.config()
		c.RelayURL = address
		if _, err := New(t.Context(), c); !errors.Is(err, ErrConfiguration) {
			t.Error("accepted", address, err)
		}
	}
}

func TestConnectionRequestsAreProtected(t *testing.T) {
	f, r, _ := withRelay(t)
	f.browser().api(401, "GET", "connections", "")
	b := f.signedIn("alex")
	before := r.Calls()
	for _, headers := range []map[string]string{{"X-GoreeShield-Token": "wrong"}, {"X-GoreeShield-Token": ""}, {"Origin": "https://evil.example"}, {"Sec-Fetch-Site": "cross-site"}} {
		if response, _ := b.send("POST", f.site.URL+"/api/v1/connections/withdraw-all", `{}`, headers); response.StatusCode != 403 {
			t.Error(headers, response.StatusCode)
		}
	}
	b.api(405, "GET", "connections/withdraw-all", "")
	b.api(403, "DELETE", "connections", "") // no origin
	b.api(404, "GET", "connections/1", "")
	if r.Calls() != before {
		t.Error("a refused request reached Relay")
	}
}
