//go:build linux

package personal

import (
	"errors"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/GoreeCloud/goreeshield/internal/identity"
	"github.com/GoreeCloud/goreeshield/internal/identity/issuertest"
	"github.com/GoreeCloud/goreeshield/internal/scoped"
)

const (
	appSync = "demo-app-sync"
	syncAPI = "opensync-api"
)

var services = map[string][]string{syncAPI: {appSync}, "relay-api": {remote}}

func (f *fixture) serving() *Service {
	f.t.Helper()
	c, err := identity.Connect(f.t.Context(), identity.Config{Issuer: f.Space("personal"), Key: f.APIKey,
		Clients: []string{issuertest.App}, Services: services, Instance: "home", RootCAs: f.Roots()})
	if err != nil {
		f.t.Fatal(err)
	}
	s, err := New(c, scoped.Directory{Root: f.root})
	if err != nil {
		f.t.Fatal(err)
	}
	return s
}

// exchanged is what Identity gives a service in return for the person's token.
func (f *fixture) exchanged(service, subject string, changes issuertest.Claims) string {
	claims := issuertest.Claims{"client_id": service, "azp": service, "scope": identity.ConsentScope}
	maps.Copy(claims, changes)
	return f.Token(f.t, "personal", subject, "", claims)
}

func consented(t *testing.T, s *Service, token, purpose string, want bool) {
	t.Helper()
	if got, err := s.Consented(t.Context(), token, purpose); err != nil || got != want {
		t.Fatalf("got %v %v, want %v", got, err, want)
	}
}

func TestServiceLearnsOnePersonsAnswerToItsOwnQuestion(t *testing.T) {
	f, _ := setup(t)
	s := f.serving()
	a, b := f.token(alice, both), f.token(bob, both)
	forAlice, forBob := f.exchanged(syncAPI, alice, nil), f.exchanged(syncAPI, bob, nil)
	consented(t, s, forAlice, appSync, false)
	allow(t, s, a, metrics)
	allow(t, s, a, remote)
	consented(t, s, forAlice, appSync, false)
	allow(t, s, a, appSync)
	consented(t, s, forAlice, appSync, true)
	consented(t, s, forBob, appSync, false)
	allow(t, s, b, appSync)

	// A withdrawal counts at once, with the same token.
	if _, err := s.Withdraw(t.Context(), a, appSync); err != nil {
		t.Fatal(err)
	}
	consented(t, s, forAlice, appSync, false)
	consented(t, s, forBob, appSync, true)

	// Another service's purpose, an unknown one and none look the same.
	for _, purpose := range []string{metrics, remote, "private-name", ""} {
		if got, err := s.Consented(t.Context(), forAlice, purpose); got || !errors.Is(err, ErrInvalid) || strings.Contains(err.Error(), "private-name") {
			t.Errorf("%q: %v %v", purpose, got, err)
		}
	}
	consented(t, s, f.exchanged("relay-api", alice, nil), remote, true)
}

func TestOnlyAnExchangedTokenOfAListedServiceCanAsk(t *testing.T) {
	f, plain := setup(t)
	s := f.serving()
	allow(t, s, f.token(alice, both), appSync)
	good := f.exchanged(syncAPI, alice, nil)
	refused := func(name string, s *Service, token string) {
		t.Helper()
		if got, err := s.Consented(t.Context(), token, appSync); got || !errors.Is(err, ErrDenied) {
			t.Errorf("%s: %v %v", name, got, err)
		}
	}
	for name, changes := range map[string]issuertest.Claims{
		"the person's own app":  {"client_id": issuertest.App, "azp": issuertest.App},
		"an unlisted service":   {"client_id": "mesh-api", "azp": "mesh-api"},
		"a mixed-up service":    {"azp": "relay-api"},
		"the service itself":    {"auth_time": nil},
		"another audience":      {"aud": syncAPI},
		"no permission":         {"scope": "openid"},
		"permission to view":    {"scope": identity.ReadScope},
		"more than one purpose": {"scope": identity.ConsentScope + " " + identity.ReadScope},
	} {
		refused(name, s, f.exchanged(syncAPI, alice, changes))
	}
	refused("no service is listed", plain, good)
	// Asking is all it can do, whatever its token says.
	everyCall(t, s, good, ErrDenied)
	for _, scope := range []string{identity.ReadScope, identity.WriteScope} {
		everyCall(t, s, f.exchanged(syncAPI, alice, issuertest.Claims{"scope": scope}), ErrDenied)
	}

	f.SetDown(true)
	if got, err := s.Consented(t.Context(), good, appSync); got || !errors.Is(err, ErrUnavailable) {
		t.Error("an outage gave an answer", got, err)
	}
	f.SetDown(false)
	f.Revoke(t, good)
	refused("a revoked token", s, good)

	files, _ := filepath.Glob(filepath.Join(f.root, "instance-*.json"))
	if len(files) != 1 || os.WriteFile(files[0], []byte(`{}`), 0o600) != nil {
		t.Fatal(files)
	}
	if got, err := s.Consented(t.Context(), f.exchanged(syncAPI, alice, nil), appSync); got || !errors.Is(err, ErrStorage) {
		t.Error("damaged choices gave an answer", got, err)
	}
}

func TestServicesAreListedExactlyOrNotAtAll(t *testing.T) {
	f, _ := setup(t)
	for name, wrong := range map[string]map[string][]string{
		"an app":           {issuertest.App: {appSync}},
		"itself":           {identity.Audience: {appSync}},
		"no purpose":       {syncAPI: {}},
		"unknown purpose":  {syncAPI: {appSync, "private-name"}},
		"not a service":    {"opensync": {appSync}},
		"no service named": {"": {appSync}},
	} {
		c, err := identity.Connect(t.Context(), identity.Config{Issuer: f.Space("personal"), Key: f.APIKey,
			Clients: []string{issuertest.App}, Services: wrong, Instance: "home", RootCAs: f.Roots()})
		if err == nil {
			_, err = New(c, scoped.Directory{Root: f.root})
		}
		if !errors.Is(err, identity.ErrConfiguration) {
			t.Errorf("%s: %v", name, err)
		}
	}
	both := issuertest.App + "-api"
	_, err := identity.Connect(t.Context(), identity.Config{Issuer: f.Space("personal"), Key: f.APIKey,
		Clients: []string{both}, Services: map[string][]string{both: {appSync}}, Instance: "home", RootCAs: f.Roots()})
	if !errors.Is(err, identity.ErrConfiguration) {
		t.Error("one client was both an app and a service", err)
	}
}
