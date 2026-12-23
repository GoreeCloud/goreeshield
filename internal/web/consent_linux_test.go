//go:build linux

package web

import (
	"net/http"
	"strings"
	"testing"

	"github.com/GoreeCloud/goreeshield/internal/identity"
	"github.com/GoreeCloud/goreeshield/internal/identity/issuertest"
)

const appSync = "demo-app-sync"

func TestServiceAsksAboutOnePurpose(t *testing.T) {
	f := setup(t)
	token := f.issuer.Token(t, "personal", issuertest.People["alex"], "", issuertest.Claims{
		"client_id": "opensync-api", "azp": "opensync-api", "scope": identity.ConsentScope})
	question := `{"purpose":"` + appSync + `"}`
	ask := func(want int, method, body string, headers map[string]string) string {
		t.Helper()
		all := map[string]string{"Authorization": "Bearer " + token, "Content-Type": "application/json", "Origin": "", "X-Goreeshield-Token": ""}
		for k, v := range headers {
			all[k] = v
		}
		response, text := f.browser().send(method, f.site.URL+ConsentPath, body, all)
		if response.StatusCode != want {
			t.Fatalf("status %d, want %d: %s", response.StatusCode, want, text)
		}
		if want == http.StatusOK && response.Header.Get("Cache-Control") != "no-store" {
			t.Error("the answer can be stored")
		}
		if strings.Contains(text, token) || strings.Contains(text, "private-name") {
			t.Error("the answer repeats what was sent")
		}
		return strings.TrimSpace(text)
	}
	// Until the owner lists a service this is a page that does not exist, which
	// cannot be posted to, and nobody looks at the token.
	before := f.issuer.CheckCount()
	ask(http.StatusMethodNotAllowed, "POST", question, nil)
	ask(http.StatusNotFound, "GET", "", nil)
	if f.issuer.CheckCount() != before {
		t.Error("an unlisted service was answered")
	}
	c := f.config()
	c.Services = map[string][]string{"opensync-api": {appSync}}
	s, err := New(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	f.server = s

	if got := ask(200, "POST", question, nil); got != `{"allowed":false}` {
		t.Fatal(got)
	}
	alex := f.signedIn("alex")
	alex.allow(appSync)
	if got := ask(200, "POST", question, nil); got != `{"allowed":true}` {
		t.Fatal(got)
	}
	alex.api(200, "POST", "choices", withdraw(appSync))
	if got := ask(200, "POST", question, nil); got != `{"allowed":false}` {
		t.Fatal(got)
	}

	ask(405, "GET", "", nil)
	for _, wrong := range []map[string]string{{"Authorization": ""}, {"Authorization": token}, {"Authorization": "Bearer "}, {"Authorization": "Bearer x"}} {
		ask(401, "POST", question, wrong)
	}
	// A browser never asks, whoever it belongs to.
	for _, browser := range []map[string]string{{"Origin": f.site.URL}, {"Cookie": "a=b"}, {"Sec-Fetch-Site": "same-origin"}} {
		ask(403, "POST", question, browser)
	}
	for _, body := range []string{"", "[]", `{"purpose":1}`, `{"purpose":"x","person":"blair"}`, question + question, `{"purpose":"a","purpose":"b"}`} {
		ask(400, "POST", body, nil)
	}
	ask(400, "POST", question, map[string]string{"Content-Type": "text/plain"})
	ask(403, "POST", `{"purpose":"private-name"}`, nil)
	ask(403, "POST", `{"purpose":"`+metrics+`"}`, nil)
	f.issuer.SetDown(true)
	ask(503, "POST", question, nil)
	f.issuer.SetDown(false)
	f.issuer.Revoke(t, token)
	ask(401, "POST", question, nil)
}
