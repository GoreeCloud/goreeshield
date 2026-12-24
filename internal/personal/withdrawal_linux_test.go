//go:build linux

package personal

import (
	"errors"
	"maps"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/GoreeCloud/goreeshield/internal/authz"
	"github.com/GoreeCloud/goreeshield/internal/identity"
	"github.com/GoreeCloud/goreeshield/internal/identity/issuertest"
	"github.com/GoreeCloud/goreeshield/internal/scoped"
)

const deleter = "opensync-cleanup"

func (f *fixture) deleting(deleters map[string][]string) (*Service, error) {
	c, err := identity.Connect(f.t.Context(), identity.Config{Issuer: f.Space("personal"), Key: f.APIKey, Clients: []string{issuertest.App},
		Services: services, Deleters: deleters, Instance: "home", RootCAs: f.Roots()})
	if err != nil {
		return nil, err
	}
	return New(c, scoped.Directory{Root: f.root})
}

// own is a program's token for itself: nobody signed in.
func (f *fixture) own(program string, changes issuertest.Claims) string {
	claims := issuertest.Claims{"client_id": program, "azp": program, "scope": identity.WithdrawalsScope, "auth_time": nil}
	maps.Copy(claims, changes)
	return f.Token(f.t, "personal", "service-account-0001", "", claims)
}

func TestAProgramLearnsSinceWhenOnePurposeIsOff(t *testing.T) {
	f, _ := setup(t)
	s, err := f.deleting(map[string][]string{deleter: {appSync}, "relay-cleanup": {remote}})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	s.now = func() time.Time { return now }
	token := f.own(deleter, nil)
	since := func(person string, want time.Time, wanted bool) {
		t.Helper()
		if at, ok, err := s.WithdrawnSince(t.Context(), token, appSync, person); err != nil || ok != wanted || !at.Equal(want) {
			t.Fatal(person, at, ok, err)
		}
	}
	a, b := f.token(alice, both), f.token(bob, both)
	since(alice, time.Time{}, false)
	allow(t, s, a, appSync)
	allow(t, s, a, remote)
	allow(t, s, b, appSync)
	since(alice, time.Time{}, false)
	off := now.Add(time.Minute)
	now = off
	if _, err := s.Withdraw(t.Context(), a); err != nil {
		t.Fatal(err)
	}
	since(alice, off, true)
	since(bob, time.Time{}, false)
	since("nobody-0001", time.Time{}, false)
	// A date that is still to come is not a date.
	now = off.Add(-time.Second)
	since(alice, time.Time{}, false)
	now = off
	// Turning it off again does not start over; agreeing again ends it.
	now = now.Add(time.Hour)
	if _, err := s.Withdraw(t.Context(), a, appSync); err != nil {
		t.Fatal(err)
	}
	since(alice, off, true)
	allow(t, s, a, appSync)
	since(alice, time.Time{}, false)

	files, _ := filepath.Glob(filepath.Join(f.root, "instance-*.json"))
	if len(files) != 2 {
		t.Fatal("asking about somebody left a trace", files)
	}
	for _, wrong := range [][2]string{{remote, alice}, {metrics, alice}, {"private-name", alice}, {"", alice}, {appSync, ""}, {appSync, "../x"}} {
		if _, ok, err := s.WithdrawnSince(t.Context(), token, wrong[0], wrong[1]); ok || !errors.Is(err, ErrInvalid) {
			t.Error(wrong, ok, err)
		}
	}
	for _, file := range files {
		if os.WriteFile(file, []byte(`{}`), 0o600) != nil {
			t.Fatal(file)
		}
	}
	if _, ok, err := s.WithdrawnSince(t.Context(), token, appSync, alice); ok || !errors.Is(err, ErrStorage) {
		t.Error("damaged choices gave a date", ok, err)
	}
}

func TestOnlyAListedProgramAsItselfLearnsADate(t *testing.T) {
	f, plain := setup(t)
	s, err := f.deleting(map[string][]string{deleter: {appSync}})
	if err != nil {
		t.Fatal(err)
	}
	a := f.token(alice, both)
	allow(t, s, a, appSync)
	if _, err := s.Withdraw(t.Context(), a, appSync); err != nil {
		t.Fatal(err)
	}
	good := f.own(deleter, nil)
	refused := func(name string, s *Service, token string) {
		t.Helper()
		if _, ok, err := s.WithdrawnSince(t.Context(), token, appSync, alice); ok || !errors.Is(err, ErrDenied) {
			t.Errorf("%s: %v %v", name, ok, err)
		}
	}
	for name, changes := range map[string]issuertest.Claims{
		"a person":             {"auth_time": time.Now().Unix()},
		"an unlisted program":  {"client_id": "relay-cleanup", "azp": "relay-cleanup"},
		"a mixed-up program":   {"azp": "relay-cleanup"},
		"a forwarding service": {"client_id": syncAPI, "azp": syncAPI},
		"another audience":     {"aud": syncAPI},
		"no permission":        {"scope": "openid"},
		"asking for consent":   {"scope": identity.ConsentScope},
		"more than one":        {"scope": identity.WithdrawalsScope + " " + identity.ReadScope},
	} {
		refused(name, s, f.own(deleter, changes))
	}
	refused("the person's app", s, a)
	refused("a service for the person", s, f.exchanged(syncAPI, alice, issuertest.Claims{"scope": identity.WithdrawalsScope}))
	refused("no program is listed", plain, good)
	// The permission alone is not enough: the token must be a program's own.
	c, err := identity.Connect(t.Context(), identity.Config{Issuer: f.Space("personal"), Key: f.APIKey, Clients: []string{issuertest.App},
		Deleters: map[string][]string{deleter: {appSync}}, Instance: "home", RootCAs: f.Roots()})
	if err != nil {
		t.Fatal(err)
	}
	guard, err := c.Guard(identity.WithdrawalsScope)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := guard.Verifier.Verify(t.Context(), good); err != nil {
		t.Error("the program itself was refused", err)
	}
	if _, err := guard.Verifier.Verify(t.Context(), f.token(alice, identity.WithdrawalsScope)); !errors.Is(err, authz.ErrDenied) {
		t.Error("a person's app was taken for a program", err)
	}
	// One date is all it gets, whatever its token says.
	for _, scope := range []string{identity.WithdrawalsScope, identity.ReadScope, identity.WriteScope, identity.ConsentScope} {
		token := f.own(deleter, issuertest.Claims{"scope": scope})
		everyCall(t, s, token, ErrDenied)
		if got, err := s.Consented(t.Context(), token, appSync); got || !errors.Is(err, ErrDenied) {
			t.Error("a program asked for consent", got, err)
		}
	}
	f.SetDown(true)
	if _, ok, err := s.WithdrawnSince(t.Context(), good, appSync, alice); ok || !errors.Is(err, ErrUnavailable) {
		t.Error("an outage gave an answer", ok, err)
	}
	f.SetDown(false)
	f.Revoke(t, good)
	refused("a revoked token", s, good)
}

func TestProgramsAreListedExactlyOrNotAtAll(t *testing.T) {
	f, _ := setup(t)
	for name, wrong := range map[string]map[string][]string{
		"an app":              {issuertest.App: {appSync}},
		"a receiving service": {"relay-api": {appSync}},
		"itself":              {identity.Audience: {appSync}},
		"no purpose":          {deleter: {}},
		"unknown purpose":     {deleter: {appSync, "private-name"}},
		"no program named":    {"": {appSync}},
	} {
		if _, err := f.deleting(wrong); !errors.Is(err, identity.ErrConfiguration) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
