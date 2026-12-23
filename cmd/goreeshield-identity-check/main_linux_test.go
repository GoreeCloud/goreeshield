//go:build linux

package main

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/GoreeCloud/goreeshield/internal/identity"
	"github.com/GoreeCloud/goreeshield/internal/identity/issuertest"
)

func TestConversation(t *testing.T) {
	issuer := issuertest.New(t)
	dir := t.TempDir()
	cert := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuer.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	token := issuer.Token(t, "test", "11111111-aaaa-4aaa-8aaa-111111111111", identity.ReadScope+" "+identity.WriteScope, nil)
	in, feed := io.Pipe()
	result, out := io.Pipe()
	done := make(chan error, 1)
	go func() {
		err := run(in, out, regexp.MustCompile(`^https://127\.0\.0\.1:\d+/realms/test$`))
		_ = out.CloseWithError(io.EOF)
		done <- err
	}()
	var seen bytes.Buffer
	replies := json.NewDecoder(io.TeeReader(result, &seen))
	ask := func(v any) reply {
		t.Helper()
		if err := json.NewEncoder(feed).Encode(v); err != nil {
			t.Fatal(err)
		}
		var r reply
		if err := replies.Decode(&r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	root, keyFile := filepath.Join(dir, "choices"), filepath.Join(dir, "api.key")
	if err := issuer.APIKey.Save(keyFile); err != nil {
		t.Fatal(err)
	}
	ask(config{Issuer: issuer.Space("test"), Key: keyFile, CAFile: cert, Instance: "test-home", Directory: root, Clients: []string{issuertest.App},
		Services: map[string][]string{"opensync-api": {"demo-app-sync"}}})
	if seen.String() != "{\"ready\":true}\n" {
		t.Fatal("unexpected ready message", seen.String())
	}
	const metrics = "demo-local-metrics"
	reviewed := ask(call{Do: "explain", Token: token, Purpose: metrics}).Reviewed
	if r := ask(call{Do: "allow", Token: token, Purpose: metrics, Reviewed: reviewed}); !r.OK || len(r.View.Allowed) != 1 {
		t.Fatal("allow", r)
	}
	if r := ask(call{Do: "allow", Token: token, Purpose: metrics, Reviewed: reviewed}); r.OK || r.Refused != "changed" {
		t.Fatal("reused review", r)
	}
	if r := ask(call{Do: "view", Token: "bad"}); r.OK || r.Refused != "denied" {
		t.Fatal("bad token", r)
	}
	service := issuer.Token(t, "test", "11111111-aaaa-4aaa-8aaa-111111111111", "", issuertest.Claims{"client_id": "opensync-api", "azp": "opensync-api", "scope": identity.ConsentScope})
	if r := ask(call{Do: "consented", Token: service, Purpose: "demo-app-sync"}); !r.OK || r.Allowed == nil || *r.Allowed {
		t.Fatal("consented", r)
	}
	if r := ask(call{Do: "consented", Token: service, Purpose: metrics}); r.OK || r.Refused != "invalid" {
		t.Fatal("another purpose", r)
	}
	if r := ask(call{Do: "withdraw-all", Token: token}); !r.OK || len(r.View.Allowed) != 0 {
		t.Fatal("withdraw", r)
	}
	_ = feed.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	for _, private := range []string{token, keyFile, "PRIVATE", "11111111", root} {
		if strings.Contains(seen.String(), private) {
			t.Fatal("reply disclosed private input")
		}
	}
}

func TestOnlyTheFixtureIssuerIsAccepted(t *testing.T) {
	for _, issuer := range []string{
		"", "https://identity.example.invalid/realms/identity-shield-main-ci", "http://127.0.0.1:18765/realms/identity-shield-main-ci",
		"https://127.0.0.1:18765/realms/master", "https://127.0.0.1:18765/realms/identity-shield-main-ci/x", "https://127x0.0.1:18765/realms/identity-shield-main-ci",
	} {
		body, _ := json.Marshal(config{Issuer: issuer})
		if err := run(bytes.NewReader(body), io.Discard, fixtureIssuer); err == nil || !strings.Contains(err.Error(), "only the disposable") {
			t.Errorf("%q: %v", issuer, err)
		}
	}
}
